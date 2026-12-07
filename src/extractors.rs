use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::App;
use crate::state::AppState;

/// Extractor for the app making an API call, identified by the `X-App-Id` / `X-App-Secret` headers.
///
/// Every management endpoint (signup, login, token exchange, verify) is scoped to a
/// registered application, making AuthForge multi-tenant from day one.
#[derive(Debug, Clone)]
pub struct CurrentApp(pub App);

impl FromRequestParts<AppState> for CurrentApp {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> AppResult<Self> {
        let headers = &parts.headers;
        let app_id = headers
            .get("x-app-id")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| AppError::Unauthorized("Missing X-App-Id header.".into()))?;
        let secret = headers
            .get("x-app-secret")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| AppError::Unauthorized("Missing X-App-Secret header.".into()))?;

        let app_id: Uuid = app_id
            .parse()
            .map_err(|_| AppError::Unauthorized("X-App-Id must be a UUID.".into()))?;

        let app = sqlx::query_as::<_, App>(
            "SELECT * FROM apps WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(app_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| AppError::Unauthorized("Unknown app.".into()))?;

        if !crate::crypto::ct_eq(&app.secret_hash, &crate::crypto::hash_token(secret)) {
            return Err(AppError::Unauthorized("Invalid app secret.".into()));
        }

        Ok(CurrentApp(app))
    }
}

/// Extractor that authenticates an end-user from a Bearer access token.
#[derive(Debug, Clone)]
pub struct AuthedUser {
    pub user_id: Uuid,
    pub app_id: Uuid,
}

impl FromRequestParts<AppState> for AuthedUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> AppResult<Self> {
        let token = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| AppError::Unauthorized("Missing Bearer token.".into()))?;

        let claims = crate::tokens::verify_access_token(&state.config, token)?;

        // Ensure the user still exists.
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL)",
        )
        .bind(claims.sub)
        .fetch_one(&state.db)
        .await
        .map_err(AppError::from)?;

        if !exists {
            return Err(AppError::Unauthorized("User no longer exists.".into()));
        }

        Ok(AuthedUser {
            user_id: claims.sub,
            app_id: claims.aud.parse().unwrap_or(Uuid::nil()),
        })
    }
}
