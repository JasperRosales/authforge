use axum::extract::{Query, State};
use axum::Json;
use chrono::Utc;
use serde::Deserialize;

use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::extractors::{AuthedUser, CurrentApp};
use crate::models::User;
use crate::routes::apps::is_email;
use crate::state::AppState;

/// GET /v1/auth/me — the authenticated user's profile.
pub async fn me(
    State(state): State<AppState>,
    user: AuthedUser,
) -> AppResult<Json<crate::models::PublicUser>> {
    let u = sqlx::query_as::<_, User>(
        "SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(user.user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::NotFound("user".into()))?;

    Ok(Json(u.to_public()))
}

/// POST /v1/auth/verify-email?token=... — consume a verification token.
#[derive(Deserialize)]
pub struct TokenQuery {
    pub token: String,
}

pub async fn verify_email(
    State(state): State<AppState>,
    Query(q): Query<TokenQuery>,
) -> AppResult<Json<serde_json::Value>> {
    let hash = crypto::hash_token(&q.token);

    let row = sqlx::query_as::<_, crate::models_tokens::VerificationToken>(
        "SELECT * FROM verification_tokens WHERE token_hash = $1 AND kind = 'email_verification' FOR UPDATE",
    )
    .bind(hash)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::Unauthorized("Invalid or already-used token.".into()))?;

    if row.used_at.is_some() {
        return Err(AppError::Unauthorized("Token already used.".into()));
    }
    if row.expires_at < Utc::now() {
        return Err(AppError::Unauthorized("Token expired.".into()));
    }

    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE verification_tokens SET used_at = $2 WHERE id = $1")
        .bind(row.id)
        .bind(Utc::now())
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE users SET email_verified = TRUE, updated_at = $2 WHERE id = $1")
        .bind(row.user_id)
        .bind(Utc::now())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    Ok(Json(serde_json::json!({ "verified": true })))
}

/// POST /v1/auth/forgot-password — always returns 200 (no user enumeration).
#[derive(Deserialize)]
pub struct ForgotPasswordRequest {
    pub email: String,
}

pub async fn forgot_password(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    Json(body): Json<ForgotPasswordRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let email = body.email.trim().to_lowercase();

    if !is_email(&email) {
        return Err(AppError::Validation("email is not valid".into()));
    }

    let user = sqlx::query_as::<_, User>(
        "SELECT * FROM users WHERE app_id = $1 AND email = $2 AND deleted_at IS NULL",
    )
    .bind(app.id)
    .bind(email)
    .fetch_optional(&state.db)
    .await?;

    if let Some(user) = user {
        let raw = crypto::generate_token(32);
        let hash = crypto::hash_token(&raw);
        let expires_at = Utc::now() + chrono::Duration::hours(1);

        sqlx::query(
            "INSERT INTO verification_tokens (user_id, token_hash, kind, expires_at) VALUES ($1, $2, 'password_reset', $3)",
        )
        .bind(user.id)
        .bind(hash)
        .bind(expires_at)
        .execute(&state.db)
        .await?;

        tracing::info!(
            "password reset link for {}: {}/v1/auth/reset-password?token={}",
            user.email,
            state.config.app_base_url,
            raw
        );
    }

    // Same response regardless of whether the account exists.
    Ok(Json(serde_json::json!({
        "message": "If an account with that email exists, a reset link has been sent."
    })))
}

/// POST /v1/auth/reset-password — consumes a reset token, sets the new password,
/// revokes all refresh tokens (logout everywhere).
#[derive(Deserialize)]
pub struct ResetPasswordRequest {
    pub token: String,
    pub new_password: String,
}

pub async fn reset_password(
    State(state): State<AppState>,
    Json(body): Json<ResetPasswordRequest>,
) -> AppResult<Json<serde_json::Value>> {
    if body.new_password.len() < 8 {
        return Err(AppError::Validation(
            "password must be at least 8 characters".into(),
        ));
    }

    let hash = crypto::hash_token(&body.token);
    let row = sqlx::query_as::<_, crate::models_tokens::VerificationToken>(
        "SELECT * FROM verification_tokens WHERE token_hash = $1 AND kind = 'password_reset' FOR UPDATE",
    )
    .bind(hash)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::Unauthorized("Invalid or already-used token.".into()))?;

    if row.used_at.is_some() {
        return Err(AppError::Unauthorized("Token already used.".into()));
    }
    if row.expires_at < Utc::now() {
        return Err(AppError::Unauthorized("Token expired.".into()));
    }

    let password_hash = crypto::hash_password(&body.new_password)?;
    let now = Utc::now();

    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE verification_tokens SET used_at = $2 WHERE id = $1")
        .bind(row.id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE users SET password_hash = $2, updated_at = $3 WHERE id = $1")
        .bind(row.user_id)
        .bind(password_hash)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    // Logout everywhere.
    sqlx::query("UPDATE refresh_tokens SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL")
        .bind(row.user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    Ok(Json(serde_json::json!({ "reset": true })))
}

/// POST /v1/auth/logout — revoke the given refresh token.
#[derive(Deserialize)]
pub struct LogoutRequest {
    pub refresh_token: String,
}

pub async fn logout(
    State(state): State<AppState>,
    CurrentApp(_app): CurrentApp,
    Json(body): Json<LogoutRequest>,
) -> AppResult<Json<serde_json::Value>> {
    let token_hash = crypto::hash_token(&body.refresh_token);
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL",
    )
    .bind(token_hash)
    .bind(Utc::now())
    .execute(&state.db)
    .await?;

    Ok(Json(serde_json::json!({ "logged_out": true })))
}

/// POST /v1/auth/logout-all — revoke every refresh token for the authenticated user.
pub async fn logout_all(
    State(state): State<AppState>,
    user: AuthedUser,
) -> AppResult<Json<serde_json::Value>> {
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user.user_id)
    .bind(Utc::now())
    .execute(&state.db)
    .await?;

    Ok(Json(serde_json::json!({ "logged_out": true })))
}
