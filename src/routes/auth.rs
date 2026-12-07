use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::extractors::CurrentApp;
use crate::models::User;
use crate::routes::apps::is_email;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct SignupRequest {
    pub email: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub user: crate::models::PublicUser,
    pub access_token: String,
    pub access_token_expires_at: i64,
    pub refresh_token: String,
    pub token_type: String,
}

const MIN_PASSWORD_LEN: usize = 8;

/// POST /v1/auth/signup
pub async fn signup(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    Json(body): Json<SignupRequest>,
) -> AppResult<(StatusCode, Json<AuthResponse>)> {
    let email = body.email.trim().to_lowercase();
    if !is_email(&email) {
        return Err(AppError::Validation("email is not valid".into()));
    }
    if body.password.len() < MIN_PASSWORD_LEN {
        return Err(AppError::Validation(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }

    let existing = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM users WHERE app_id = $1 AND email = $2 AND deleted_at IS NULL)",
    )
    .bind(app.id)
    .bind(&email)
    .fetch_one(&state.db)
    .await?;
    if existing {
        return Err(AppError::Conflict("a user with this email already exists".into()));
    }

    let password_hash = crypto::hash_password(&body.password)?;

    let user = sqlx::query_as::<_, User>(
        "INSERT INTO users (app_id, email, password_hash) VALUES ($1, $2, $3) RETURNING *",
    )
    .bind(app.id)
    .bind(&email)
    .bind(password_hash)
    .fetch_one(&state.db)
    .await?;

    create_verification_and_log(&state, &user).await;

    let resp = build_auth_response(&state, &user).await?;
    Ok((StatusCode::CREATED, resp))
}

/// POST /v1/auth/login
pub async fn login(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    Json(body): Json<SignupRequest>,
) -> AppResult<Json<AuthResponse>> {
    let email = body.email.trim().to_lowercase();

    let user = sqlx::query_as::<_, User>(
        "SELECT * FROM users WHERE app_id = $1 AND email = $2 AND deleted_at IS NULL",
    )
    .bind(app.id)
    .bind(&email)
    .fetch_optional(&state.db)
    .await?;

    // Always run a hash verification to avoid trivially timing-distinguishing
    // unknown users from wrong passwords.
    let Some(user) = user else {
        let _ = crypto::verify_password(&body.password, &crypto::hash_password("dummy").unwrap());
        return Err(AppError::InvalidCredentials);
    };

    if !crypto::verify_password(&body.password, &user.password_hash) {
        return Err(AppError::InvalidCredentials);
    }

    Ok(build_auth_response(&state, &user).await?)
}

/// POST /v1/auth/refresh — exchange a refresh token for a new access token.
/// Refresh tokens are rotated on every use; the old one is revoked.
#[derive(Deserialize)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

pub async fn refresh(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    Json(body): Json<RefreshRequest>,
) -> AppResult<Json<AuthResponse>> {
    let token_hash = crypto::hash_token(&body.refresh_token);

    let row = sqlx::query_as::<_, crate::models_tokens::RefreshToken>(
        "SELECT * FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE",
    )
    .bind(&token_hash)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::Unauthorized("Invalid refresh token.".into()))?;

    if row.revoked_at.is_some() {
        // Reuse of a revoked token: revoke the whole family defensively.
        sqlx::query("UPDATE refresh_tokens SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL")
            .bind(row.user_id)
            .bind(Utc::now())
            .execute(&state.db)
            .await?;
        return Err(AppError::Unauthorized("Refresh token already used.".into()));
    }

    if row.expires_at < Utc::now() {
        return Err(AppError::Unauthorized("Refresh token expired.".into()));
    }

    if row.app_id != app.id {
        return Err(AppError::Unauthorized("Refresh token does not belong to this app.".into()));
    }

    let user = sqlx::query_as::<_, User>(
        "SELECT * FROM users WHERE id = $1 AND deleted_at IS NULL",
    )
    .bind(row.user_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| AppError::Unauthorized("User no longer exists.".into()))?;

    // Rotate: revoke old, issue new.
    sqlx::query("UPDATE refresh_tokens SET revoked_at = $2 WHERE id = $1")
        .bind(row.id)
        .bind(Utc::now())
        .execute(&state.db)
        .await?;

    Ok(build_auth_response(&state, &user).await?)
}

/// Shared: build tokens for a user and persist a new refresh token.
pub async fn build_auth_response(state: &AppState, user: &User) -> AppResult<Json<AuthResponse>> {
    let (access_token, exp) =
        crate::tokens::issue_access_token(&state.config, user.id, user.app_id)?;

    let refresh_token = crypto::generate_token(48);
    let refresh_hash = crypto::hash_token(&refresh_token);
    let expires_at = Utc::now() + chrono::Duration::days(state.config.refresh_token_ttl_days);

    sqlx::query(
        "INSERT INTO refresh_tokens (user_id, app_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(user.id)
    .bind(user.app_id)
    .bind(refresh_hash)
    .bind(expires_at)
    .execute(&state.db)
    .await?;

    Ok(Json(AuthResponse {
        user: user.to_public(),
        access_token,
        access_token_expires_at: exp,
        refresh_token,
        token_type: "Bearer".into(),
    }))
}

/// Fire-and-forget "send verification email". In this build we log the link;
/// swap the `deliver` fn for an SMTP/API client in production.
async fn create_verification_and_log(state: &AppState, user: &User) {
    let raw = crypto::generate_token(32);
    let hash = crypto::hash_token(&raw);
    let expires_at = Utc::now() + chrono::Duration::hours(24);

    let res = sqlx::query(
        "INSERT INTO verification_tokens (user_id, token_hash, kind, expires_at) VALUES ($1, $2, 'email_verification', $3)",
    )
    .bind(user.id)
    .bind(hash)
    .bind(expires_at)
    .execute(&state.db)
    .await;

    match res {
        Ok(_) => tracing::info!(
            "verification link for {}: {}/v1/auth/verify-email?token={}",
            user.email,
            state.config.app_base_url,
            raw
        ),
        Err(e) => tracing::error!("failed to create verification token: {e:?}"),
    }
}
