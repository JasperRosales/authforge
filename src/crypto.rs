//! Passwords, random tokens, and encryption of the signing keys.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use ring::{aead, digest, hkdf};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

use crate::error::{AppError, AppResult};

/// Far beyond any passphrase, and short enough that nobody can make hashing costly.
const MAX_PASSWORD_CHARS: usize = 128;
/// How long a sign-in may wait for its turn before the server admits it is overloaded.
const HASH_QUEUE_TIMEOUT: Duration = Duration::from_secs(10);

/// Argon2id hashing, away from the async threads and never more at once than there
/// are CPU cores: each hash needs 19 MB and a core to itself.
pub struct Passwords {
    slots: Arc<Semaphore>,
    min_length: usize,
    /// Checked when the account doesn't exist, so that takes just as long.
    dummy: String,
}

impl Passwords {
    pub fn new(min_length: usize) -> anyhow::Result<Self> {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        Ok(Self {
            slots: Arc::new(Semaphore::new(cores)),
            min_length,
            dummy: hash_password(&generate_token(32))?,
        })
    }

    /// Checks that a new password is good enough and hashes it. `personal` holds words
    /// an attacker would try first, such as the user's email address.
    pub async fn hash_new(&self, password: String, personal: Vec<String>) -> AppResult<String> {
        let min_length = self.min_length;
        self.run(move || {
            check_strength(&password, min_length, &personal).map_err(AppError::Validation)?;
            Ok(hash_password(&password)?)
        })
        .await?
    }

    /// Takes the same time whether or not there is a stored hash.
    pub async fn verify(&self, password: String, stored: Option<&str>) -> AppResult<bool> {
        let known = stored.is_some();
        let hash = stored.unwrap_or(&self.dummy).to_string();
        self.run(move || {
            // Hashing only needs the length to be bounded; old passwords may be long.
            let matches = password.len() <= 4096
                && PasswordHash::new(&hash).is_ok_and(|h| {
                    Argon2::default()
                        .verify_password(password.as_bytes(), &h)
                        .is_ok()
                });
            matches && known
        })
        .await
    }

    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> AppResult<T> {
        let slot = tokio::time::timeout(HASH_QUEUE_TIMEOUT, self.slots.clone().acquire_owned())
            .await
            .map_err(|_| AppError::Unavailable)?
            .context("password slots closed")?;
        // The slot moves along: the work goes on even if the caller hangs up.
        let result = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            work()
        });
        Ok(result.await.context("password task failed")?)
    }
}

fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default().hash_password(password.as_bytes(), &salt);
    Ok(hash.map_err(|e| anyhow!("argon2: {e}"))?.to_string())
}

fn check_strength(password: &str, min_length: usize, personal: &[String]) -> Result<(), String> {
    let length = password.chars().count();
    if length < min_length {
        return Err(format!("password must be at least {min_length} characters"));
    }
    if length > MAX_PASSWORD_CHARS {
        return Err(format!(
            "password must be at most {MAX_PASSWORD_CHARS} characters"
        ));
    }
    let words: Vec<&str> = personal.iter().map(String::as_str).collect();
    if zxcvbn::zxcvbn(password, &words).score() < zxcvbn::Score::Two {
        return Err("password is too easy to guess; try a few unrelated words".into());
    }
    Ok(())
}

/// A random URL-safe token with `bytes` bytes of randomness.
pub fn generate_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    // Only fails when the system has no randomness at all, and then nothing is safe.
    SystemRandom::new()
        .fill(&mut buf)
        .expect("system randomness");
    URL_SAFE_NO_PAD.encode(buf)
}

/// SHA-256 in hex. Tokens and app secrets are stored like this; they are random, so
/// unlike passwords they need no slow hash.
pub fn hash_token(token: &str) -> String {
    let digest = digest::digest(&digest::SHA256, token.as_bytes());
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Compares a secret with a stored [`hash_token`] in constant time.
pub fn matches_hash(secret: &str, hash: &str) -> bool {
    hash_token(secret).as_bytes().ct_eq(hash.as_bytes()).into()
}

/// AES-256-GCM with a key derived from `secret`. `context` must be the same to decrypt.
pub fn encrypt(secret: &str, context: &str, plain: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut nonce = [0u8; aead::NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow!("no randomness"))?;
    let mut out = plain.to_vec();
    cipher(secret)?
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(context.as_bytes()),
            &mut out,
        )
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok([nonce.as_slice(), &out].concat())
}

pub fn decrypt(secret: &str, context: &str, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
    let (nonce, body) = sealed
        .split_at_checked(aead::NONCE_LEN)
        .context("too short")?;
    let mut body = body.to_vec();
    let plain = cipher(secret)?
        .open_in_place(
            aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("bad nonce"))?,
            aead::Aad::from(context.as_bytes()),
            &mut body,
        )
        .map_err(|_| anyhow!("wrong key or damaged data"))?;
    Ok(plain.to_vec())
}

fn cipher(secret: &str) -> anyhow::Result<aead::LessSafeKey> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"authforge");
    let derived = salt.extract(secret.as_bytes());
    let key = derived
        .expand(&[b"signing keys v1"], &aead::AES_256_GCM)
        .map_err(|_| anyhow!("hkdf"))?;
    Ok(aead::LessSafeKey::new(aead::UnboundKey::from(key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn passwords_verify_and_unknown_accounts_never_match() {
        let passwords = Passwords::new(8).unwrap();
        let hash = passwords
            .hash_new("tall ships sail west".into(), vec![])
            .await
            .unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(passwords
            .verify("tall ships sail west".into(), Some(&hash))
            .await
            .unwrap());
        assert!(!passwords
            .verify("tall ships sail east".into(), Some(&hash))
            .await
            .unwrap());
        assert!(!passwords
            .verify("tall ships sail west".into(), None)
            .await
            .unwrap());
    }

    #[test]
    fn weak_passwords_are_refused() {
        let personal = ["jordan.reyes@example.com".to_string()];
        for bad in [
            "short",
            "password",
            "Password1!",
            "12345678",
            "qwertyuiop",
            "jordan.reyes@example.com",
        ] {
            assert!(check_strength(bad, 8, &personal).is_err(), "{bad}");
        }
        assert!(check_strength(&"x7 ".repeat(50), 8, &personal).is_err());
        for good in [
            "tall ships sail west",
            "k9#vTq2x",
            "correct horse battery staple",
        ] {
            assert!(check_strength(good, 8, &personal).is_ok(), "{good}");
        }
    }

    #[test]
    fn secrets_match_only_their_hash() {
        let token = generate_token(32);
        assert_eq!(token.len(), 43);
        assert!(matches_hash(&token, &hash_token(&token)));
        assert!(!matches_hash("other", &hash_token(&token)));
        assert_eq!(
            hash_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn decryption_needs_the_same_secret_and_context() {
        let sealed = encrypt("secret", "kid", b"private").unwrap();
        assert_eq!(decrypt("secret", "kid", &sealed).unwrap(), b"private");
        assert!(decrypt("other", "kid", &sealed).is_err());
        assert!(decrypt("secret", "other", &sealed).is_err());
        assert!(decrypt("secret", "kid", &sealed[..5]).is_err());
    }
}
