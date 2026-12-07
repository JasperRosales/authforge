use crate::config::Config;
use crate::error::{AppError, AppResult};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Subject: the user id.
    pub sub: Uuid,
    /// Issuer.
    pub iss: String,
    /// Expiration (unix seconds).
    pub exp: i64,
    /// Issued at (unix seconds).
    pub iat: i64,
    /// Custom: app this token was issued for.
    pub aud: String,
}

pub fn issue_access_token(cfg: &Config, user_id: Uuid, app_id: Uuid) -> AppResult<(String, i64)> {
    let now = chrono::Utc::now().timestamp();
    let exp = now + cfg.access_token_ttl_secs;
    let claims = Claims {
        sub: user_id,
        iss: cfg.jwt_issuer.clone(),
        exp,
        iat: now,
        aud: app_id.to_string(),
    };
    let token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(cfg.jwt_secret.as_bytes()),
    )
    .map_err(|e| AppError::Internal(anyhow::anyhow!("jwt encode error: {e}")))?;
    Ok((token, exp))
}

/// Validate a token's signature and expiry. Returns claims; caller checks `aud` against the app.
pub fn verify_access_token(cfg: &Config, token: &str) -> AppResult<Claims> {
    let mut validation = Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.set_issuer(&[cfg.jwt_issuer.clone()]);
    // We check `aud` ourselves against the calling app, so skip the library check.
    validation.validate_aud = false;
    validation.validate_exp = true;
    validation.leeway = 30;

    decode::<Claims>(
        token,
        &DecodingKey::from_secret(cfg.jwt_secret.as_bytes()),
        &validation,
    )
    .map(|data| data.claims)
    .map_err(|e| match e.kind() {
        jsonwebtoken::errors::ErrorKind::ExpiredSignature => AppError::ExpiredToken,
        _ => AppError::Unauthorized("Invalid access token.".into()),
    })
}
