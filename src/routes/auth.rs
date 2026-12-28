//! Signing up, in and out.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;

use crate::error::{AppError, AppResult};
use crate::extractors::{self, AuthedUser, Client, CurrentApp};
use crate::models::{user_columns, User};
use crate::sessions::{self, AuthResponse};
use crate::state::AppState;
use crate::{limits, validate};

#[derive(Deserialize)]
pub struct Credentials {
    email: String,
    password: String,
}

/// POST /v1/auth/signup
pub async fn signup(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    client: Client,
    extractors::Json(body): extractors::Json<Credentials>,
) -> AppResult<(StatusCode, Json<AuthResponse>)> {
    let email = validate::email(&body.email)?;
    if let Some(network) = client.network() {
        limits::SIGNUP_IP
            .take(&state.db, &[&app.id.to_string(), &network])
            .await?;
    }
    let hash = state
        .passwords
        .hash_new(body.password, vec![email.clone(), app.name.clone()])
        .await?;
    let (user, response) = sessions::sign_up(&state, app.id, &email, &hash, &client)
        .await?
        .ok_or(AppError::Conflict("A user with this email already exists."))?;
    tracing::info!(target: "authforge::audit", event = "signup", app_id = %app.id, user_id = %user.id, ip = client.ip());

    let state = state.clone();
    state
        .tasks
        .clone()
        .spawn(async move { super::account::send_verification(&state, &app, &user).await });
    Ok((StatusCode::CREATED, Json(response)))
}

/// POST /v1/auth/login
pub async fn login(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    client: Client,
    extractors::Json(body): extractors::Json<Credentials>,
) -> AppResult<Json<AuthResponse>> {
    // An address that could never sign up gets the same answer as a wrong password.
    let email = validate::email(&body.email).map_err(|_| AppError::InvalidCredentials)?;
    let app_id = app.id.to_string();
    if let Some(network) = client.network() {
        limits::LOGIN_IP
            .take(&state.db, &[&app_id, &network])
            .await?;
    }
    limits::LOGIN.take(&state.db, &[&app_id, &email]).await?;

    let user: Option<User> = sqlx::query_as(concat!(
        "SELECT ",
        user_columns!(),
        " FROM users u WHERE app_id = $1 AND email = $2 AND deleted_at IS NULL"
    ))
    .bind(app.id)
    .bind(&email)
    .fetch_optional(&state.db)
    .await?;
    let stored = user.as_ref().map(|u| u.password_hash.as_str());
    let matches = state.passwords.verify(body.password, stored).await?;
    let Some(user) = user.filter(|_| matches) else {
        tracing::warn!(target: "authforge::audit", event = "login_failed", app_id = %app.id, ip = client.ip());
        return Err(AppError::InvalidCredentials);
    };
    // Only someone who knows the password learns that the account is disabled.
    if user.disabled_at.is_some() {
        return Err(AppError::AccountDisabled);
    }
    let response = sessions::start(&state, &user, &client).await?;
    limits::LOGIN.clear(&state.db, &[&app_id, &email]).await?;
    tracing::info!(target: "authforge::audit", event = "login", app_id = %app.id, user_id = %user.id, ip = client.ip());
    Ok(Json(response))
}

#[derive(Deserialize)]
pub struct RefreshToken {
    refresh_token: String,
}

/// POST /v1/auth/refresh
pub async fn refresh(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    client: Client,
    extractors::Json(body): extractors::Json<RefreshToken>,
) -> AppResult<Json<AuthResponse>> {
    Ok(Json(
        sessions::refresh(&state, app.id, &body.refresh_token, &client).await?,
    ))
}

/// POST /v1/auth/logout
pub async fn logout(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    extractors::Json(body): extractors::Json<RefreshToken>,
) -> AppResult<Json<serde_json::Value>> {
    sessions::end_by_token(&state, app.id, &body.refresh_token).await?;
    Ok(Json(serde_json::json!({ "logged_out": true })))
}

/// POST /v1/auth/logout-all
pub async fn logout_all(
    State(state): State<AppState>,
    me: AuthedUser,
) -> AppResult<Json<serde_json::Value>> {
    sessions::end_all(&mut *state.db.acquire().await?, me.user.id, None).await?;
    tracing::info!(target: "authforge::audit", event = "logout_all", app_id = %me.user.app_id, user_id = %me.user.id);
    Ok(Json(serde_json::json!({ "logged_out": true })))
}
