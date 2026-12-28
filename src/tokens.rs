//! Access tokens and the keys that sign them.
//!
//! Tokens are signed with ES256. The public keys are published as a JWKS, so an app
//! can check a token by itself without holding anything that could forge one.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::config::Config;
use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::models::User;

/// How often an instance looks for keys rotated by another one, at most.
const RELOAD_EVERY: Duration = Duration::from_secs(300);
/// An unknown key id triggers an earlier look, but not more often than this.
const RELOAD_FOR_UNKNOWN: Duration = Duration::from_secs(10);
/// A retired key stays valid for the tokens it signed, plus the time other instances
/// may take to notice.
const RETIRED_MARGIN_SECS: i64 = 900;
/// Any number will do, as long as every instance locks the same one.
const KEY_LOCK: i64 = 0x6175_7468_6b65_7973;
const LEEWAY_SECS: u64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// The user.
    pub sub: Uuid,
    /// The app this token was issued for.
    pub aud: Uuid,
    /// The session. The token stops working here as soon as the session is revoked.
    pub sid: Uuid,
    pub iss: String,
    pub iat: i64,
    pub exp: i64,
    pub email_verified: bool,
}

#[derive(sqlx::FromRow)]
struct KeyRow {
    kid: String,
    private_key: Vec<u8>,
    public_x: String,
    public_y: String,
    active: bool,
}

struct Keys {
    kid: String,
    signer: EncodingKey,
    verifiers: HashMap<String, DecodingKey>,
    jwks: serde_json::Value,
    loaded_at: Instant,
}

pub struct Keyring {
    db: PgPool,
    config: Arc<Config>,
    keys: RwLock<Arc<Keys>>,
}

impl Keyring {
    /// Loads the keys, making the first one if there is none.
    pub async fn open(db: PgPool, config: Arc<Config>) -> anyhow::Result<Self> {
        let mut tx = db.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(KEY_LOCK)
            .execute(&mut *tx)
            .await?;

        let rows = read_rows(&mut tx, &config).await?;
        let active = rows.iter().find(|r| r.active);
        let usable = active
            .is_some_and(|r| crypto::decrypt(&config.jwt_secret, &r.kid, &r.private_key).is_ok());
        if !usable {
            if active.is_some() {
                // Whoever changed the secret probably did so because it leaked, so
                // nothing signed under the old one is trusted any more.
                tracing::warn!("JWT_SECRET has changed: replacing the signing key and ending all access tokens");
                sqlx::query("DELETE FROM signing_keys")
                    .execute(&mut *tx)
                    .await?;
            }
            create_key(&mut tx, &config).await?;
        }
        let keys = build(read_rows(&mut tx, &config).await?, &config)?;
        tx.commit().await?;
        Ok(Self {
            db,
            config,
            keys: RwLock::new(Arc::new(keys)),
        })
    }

    /// Returns the token and when it expires.
    pub async fn issue(&self, user: &User, session_id: Uuid) -> AppResult<(String, i64)> {
        let keys = self.current(RELOAD_EVERY).await;
        let iat = OffsetDateTime::now_utc().unix_timestamp();
        let claims = Claims {
            sub: user.id,
            aud: user.app_id,
            sid: session_id,
            iss: self.config.jwt_issuer.clone(),
            iat,
            exp: iat + self.config.access_token_ttl_secs,
            email_verified: user.email_verified,
        };
        let header = Header {
            kid: Some(keys.kid.clone()),
            ..Header::new(Algorithm::ES256)
        };
        let token = encode(&header, &claims, &keys.signer).context("signing a token")?;
        Ok((token, claims.exp))
    }

    /// Checks signature, issuer and expiry. Whether the session still exists is up to
    /// the caller.
    pub async fn verify(&self, token: &str) -> AppResult<Claims> {
        const INVALID: AppError = AppError::Unauthorized("Invalid access token.");
        let header = decode_header(token).map_err(|_| INVALID)?;
        let kid = header.kid.unwrap_or_default();
        let mut keys = self.current(RELOAD_EVERY).await;
        if !keys.verifiers.contains_key(&kid) {
            keys = self.current(RELOAD_FOR_UNKNOWN).await;
        }
        // Signed with a key that is gone, or by version 0.1. "Expired" makes clients
        // refresh and carry on, where "invalid" could make them sign the user out.
        let key = keys.verifiers.get(&kid).ok_or(AppError::ExpiredToken)?;

        // Naming the one algorithm rules out tokens that ask for a weaker one.
        let mut rules = Validation::new(Algorithm::ES256);
        rules.set_issuer(&[&self.config.jwt_issuer]);
        rules.leeway = LEEWAY_SECS;
        // Compared with the user's app when the session is looked up.
        rules.validate_aud = false;
        let decoded = decode(token, key, &rules).map(|data| data.claims);
        decoded.map_err(|e| match e.kind() {
            ErrorKind::ExpiredSignature => AppError::ExpiredToken,
            _ => INVALID,
        })
    }

    /// The public keys, as served at `/.well-known/jwks.json`.
    pub async fn jwks(&self) -> serde_json::Value {
        self.current(RELOAD_EVERY).await.jwks.clone()
    }

    /// Signs with a new key from now on. Tokens signed with the old one stay valid
    /// until they expire.
    pub async fn rotate(&self) -> AppResult<String> {
        let mut tx = self.db.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(KEY_LOCK)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE signing_keys SET retired_at = now() WHERE retired_at IS NULL")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM signing_keys WHERE retired_at < now() - interval '30 days'")
            .execute(&mut *tx)
            .await?;
        create_key(&mut tx, &self.config).await?;
        let keys = Arc::new(build(
            read_rows(&mut tx, &self.config).await?,
            &self.config,
        )?);
        tx.commit().await?;
        *self.keys.write().unwrap() = keys.clone();
        Ok(keys.kid.clone())
    }

    /// The keys, read again when they are older than `max_age`. If that fails, the ones
    /// at hand still work.
    async fn current(&self, max_age: Duration) -> Arc<Keys> {
        let keys = self.keys.read().unwrap().clone();
        if keys.loaded_at.elapsed() < max_age {
            return keys;
        }
        let loaded = async {
            let mut conn = self.db.acquire().await?;
            build(read_rows(&mut conn, &self.config).await?, &self.config)
        };
        match loaded.await {
            Ok(fresh) => {
                let fresh = Arc::new(fresh);
                *self.keys.write().unwrap() = fresh.clone();
                fresh
            }
            Err(e) => {
                tracing::error!(error = ?e, "could not reload the signing keys");
                keys
            }
        }
    }
}

async fn read_rows(conn: &mut PgConnection, config: &Config) -> anyhow::Result<Vec<KeyRow>> {
    let rows = sqlx::query_as(
        "SELECT kid, private_key, public_x, public_y, retired_at IS NULL AS active FROM signing_keys
         WHERE retired_at IS NULL OR retired_at > now() - $1 * interval '1 second'
         ORDER BY created_at DESC",
    )
    .bind((config.access_token_ttl_secs + RETIRED_MARGIN_SECS) as f64);
    Ok(rows.fetch_all(conn).await?)
}

async fn create_key(conn: &mut PgConnection, config: &Config) -> anyhow::Result<()> {
    let random = SystemRandom::new();
    let private = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
        .map_err(|_| anyhow!("could not generate a signing key"))?;
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, private.as_ref(), &random)
            .map_err(|e| anyhow!("unusable signing key: {e}"))?;
    // 0x04, then the two 32-byte coordinates.
    let point = pair.public_key().as_ref();
    let kid = crypto::generate_token(12);
    sqlx::query(
        "INSERT INTO signing_keys (kid, private_key, public_x, public_y) VALUES ($1, $2, $3, $4)",
    )
    .bind(&kid)
    .bind(crypto::encrypt(&config.jwt_secret, &kid, private.as_ref())?)
    .bind(URL_SAFE_NO_PAD.encode(&point[1..33]))
    .bind(URL_SAFE_NO_PAD.encode(&point[33..65]))
    .execute(conn)
    .await?;
    tracing::info!(kid, "created a signing key");
    Ok(())
}

fn build(rows: Vec<KeyRow>, config: &Config) -> anyhow::Result<Keys> {
    let active = rows
        .iter()
        .find(|r| r.active)
        .context("no active signing key")?;
    let private = crypto::decrypt(&config.jwt_secret, &active.kid, &active.private_key)
        .context("the signing key was encrypted with a different JWT_SECRET")?;
    let mut verifiers = HashMap::new();
    for row in &rows {
        verifiers.insert(
            row.kid.clone(),
            DecodingKey::from_ec_components(&row.public_x, &row.public_y)?,
        );
    }
    let public = |r: &KeyRow| {
        serde_json::json!({
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
            "kid": r.kid, "x": r.public_x, "y": r.public_y,
        })
    };
    Ok(Keys {
        kid: active.kid.clone(),
        signer: EncodingKey::from_ec_der(&private),
        jwks: serde_json::json!({ "keys": rows.iter().map(public).collect::<Vec<_>>() }),
        verifiers,
        loaded_at: Instant::now(),
    })
}
