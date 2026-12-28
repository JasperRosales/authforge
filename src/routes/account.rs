//! What signed-in users do with their own account, and the flows that go by email.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::email::{link_with_token, Email};
use crate::error::{AppError, AppResult};
use crate::extractors::{self, AuthedUser, CurrentApp, Path};
use crate::models::{app_columns, user_columns, App, PublicUser, Session, User};
use crate::state::AppState;
use crate::{crypto, limits, sessions, validate};

const VERIFY: &str = "email_verification";
const RESET: &str = "password_reset";

/// GET /v1/auth/me
pub async fn me(me: AuthedUser) -> Json<PublicUser> {
    Json((&me.user).into())
}

#[derive(Deserialize)]
pub struct DeleteAccount {
    password: String,
}

/// DELETE /v1/auth/me — the account and everything about it.
pub async fn delete_me(
    State(state): State<AppState>,
    me: AuthedUser,
    extractors::Json(body): extractors::Json<DeleteAccount>,
) -> AppResult<StatusCode> {
    confirm_password(&state, &me.user, body.password).await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(me.user.id)
        .execute(&state.db)
        .await?;
    tracing::info!(target: "authforge::audit", event = "account_deleted", app_id = %me.user.app_id, user_id = %me.user.id);
    Ok(StatusCode::NO_CONTENT)
}

/// GET /v1/auth/sessions
pub async fn list_sessions(
    State(state): State<AppState>,
    me: AuthedUser,
) -> AppResult<Json<serde_json::Value>> {
    let sessions: Vec<Session> = sqlx::query_as(
        "SELECT id, ip, user_agent, created_at, last_used_at, id = $2 AS current FROM sessions s
         WHERE user_id = $1 AND revoked_at IS NULL AND EXISTS (
             SELECT 1 FROM refresh_tokens t WHERE t.session_id = s.id AND t.revoked_at IS NULL AND t.expires_at > now())
         ORDER BY last_used_at DESC LIMIT 200",
    )
    .bind(me.user.id)
    .bind(me.session_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(serde_json::json!({ "sessions": sessions })))
}

/// DELETE /v1/auth/sessions/{id}
pub async fn end_session(
    State(state): State<AppState>,
    me: AuthedUser,
    Path(id): Path<Uuid>,
) -> AppResult<StatusCode> {
    let done =
        sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL")
            .bind(id)
            .bind(me.user.id)
            .execute(&state.db)
            .await?;
    if done.rows_affected() == 0 {
        return Err(AppError::NotFound("Session"));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ChangePassword {
    current_password: String,
    new_password: String,
}

/// POST /v1/auth/change-password — signs out all other devices.
pub async fn change_password(
    State(state): State<AppState>,
    me: AuthedUser,
    extractors::Json(body): extractors::Json<ChangePassword>,
) -> AppResult<Json<serde_json::Value>> {
    confirm_password(&state, &me.user, body.current_password).await?;
    let hash = state
        .passwords
        .hash_new(body.new_password, vec![me.user.email.clone()])
        .await?;

    let mut tx = state.db.begin().await?;
    let done =
        sqlx::query("UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1 AND password_hash = $3")
            .bind(me.user.id)
            .bind(hash)
            .bind(&me.user.password_hash)
            .execute(&mut *tx)
            .await?;
    if done.rows_affected() == 0 {
        return Err(AppError::Conflict(
            "The password was changed by another request.",
        ));
    }
    discard_tokens(&mut tx, me.user.id, RESET).await?;
    sessions::end_all(&mut tx, me.user.id, Some(me.session_id)).await?;
    tx.commit().await?;

    tracing::info!(target: "authforge::audit", event = "password_changed", app_id = %me.user.app_id, user_id = %me.user.id);
    notify_password_changed(&state, &me.user).await;
    Ok(Json(serde_json::json!({ "changed": true })))
}

/// A stolen access token must not be enough to take over or delete an account.
async fn confirm_password(state: &AppState, user: &User, password: String) -> AppResult<()> {
    let id = user.id.to_string();
    limits::REAUTH.take(&state.db, &[&id]).await?;
    if !state
        .passwords
        .verify(password, Some(&user.password_hash))
        .await?
    {
        return Err(AppError::InvalidCredentials);
    }
    limits::REAUTH.clear(&state.db, &[&id]).await
}

async fn notify_password_changed(state: &AppState, user: &User) {
    match find_app(&state.db, user.app_id).await {
        Ok(app) => state
            .mailer
            .send(Email::password_changed(&user.email, &app.name)),
        Err(e) => tracing::error!(error = ?e, "could not send the password notice"),
    }
}

async fn find_app(db: &PgPool, id: Uuid) -> sqlx::Result<App> {
    sqlx::query_as(concat!(
        "SELECT ",
        app_columns!(),
        " FROM apps a WHERE id = $1"
    ))
    .bind(id)
    .fetch_one(db)
    .await
}

/// POST /v1/auth/resend-verification
pub async fn resend_verification(
    State(state): State<AppState>,
    me: AuthedUser,
) -> AppResult<Json<serde_json::Value>> {
    if me.user.email_verified {
        return Err(AppError::Conflict(
            "This email address is already verified.",
        ));
    }
    limits::RESEND
        .take(&state.db, &[&me.user.id.to_string()])
        .await?;
    let app = find_app(&state.db, me.user.app_id).await?;
    send_verification(&state, &app, &me.user).await;
    Ok(Json(
        serde_json::json!({ "message": "A new verification link is on its way." }),
    ))
}

pub async fn send_verification(state: &AppState, app: &App, user: &User) {
    let base = app
        .verify_url
        .clone()
        .unwrap_or_else(|| format!("{}/verify-email", state.config.app_base_url));
    send_link(state, user, VERIFY, Duration::hours(24), &base, |link| {
        Email::verify_address(&user.email, &app.name, link)
    })
    .await;
}

async fn send_link(
    state: &AppState,
    user: &User,
    kind: &str,
    valid_for: Duration,
    base: &str,
    email: impl FnOnce(String) -> Email,
) {
    if state.mailer.is_off() {
        return;
    }
    let token = crypto::generate_token(32);
    let stored = sqlx::query(
        "INSERT INTO verification_tokens (user_id, token_hash, kind, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(user.id)
    .bind(crypto::hash_token(&token))
    .bind(kind)
    .bind(OffsetDateTime::now_utc() + valid_for)
    .execute(&state.db)
    .await;
    match stored {
        Ok(_) => state.mailer.send(email(link_with_token(base, &token))),
        Err(e) => tracing::error!(error = ?e, kind, "could not create a link"),
    }
}

#[derive(Deserialize)]
pub struct ForgotPassword {
    email: String,
}

/// POST /v1/auth/forgot-password — says the same, and takes the same time, whether or
/// not the account exists: looking it up happens after the response.
pub async fn forgot_password(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    extractors::Json(body): extractors::Json<ForgotPassword>,
) -> AppResult<Json<serde_json::Value>> {
    let email = validate::email(&body.email)?;
    limits::FORGOT
        .take(&state.db, &[&app.id.to_string(), &email])
        .await?;

    let tasks = state.tasks.clone();
    tasks.spawn(async move {
        let user: Result<Option<User>, _> =
            sqlx::query_as(concat!("SELECT ", user_columns!(), " FROM users u WHERE app_id = $1 AND email = $2 AND deleted_at IS NULL"))
                .bind(app.id)
                .bind(&email)
                .fetch_optional(&state.db)
                .await;
        match user {
            Ok(Some(user)) => {
                tracing::info!(target: "authforge::audit", event = "password_reset_requested", app_id = %app.id, user_id = %user.id);
                let base =
                    app.reset_url.clone().unwrap_or_else(|| format!("{}/reset-password", state.config.app_base_url));
                send_link(&state, &user, RESET, Duration::hours(1), &base, |link| {
                    Email::reset_password(&user.email, &app.name, link)
                })
                .await;
            }
            Ok(None) => {}
            Err(e) => tracing::error!(error = ?e, "could not look up an account"),
        }
    });
    Ok(Json(serde_json::json!({
        "message": "If an account with that email exists, a reset link has been sent."
    })))
}

#[derive(Deserialize)]
pub struct VerifyEmail {
    token: String,
}

/// POST /v1/auth/verify-email
pub async fn verify_email(
    State(state): State<AppState>,
    extractors::Json(body): extractors::Json<VerifyEmail>,
) -> AppResult<Json<serde_json::Value>> {
    verify(&state, &body.token).await?;
    Ok(Json(serde_json::json!({ "verified": true })))
}

#[derive(Deserialize)]
pub struct ResetPassword {
    token: String,
    new_password: String,
}

/// POST /v1/auth/reset-password
pub async fn reset_password(
    State(state): State<AppState>,
    extractors::Json(body): extractors::Json<ResetPassword>,
) -> AppResult<Json<serde_json::Value>> {
    reset(&state, &body.token, body.new_password).await?;
    Ok(Json(serde_json::json!({ "reset": true })))
}

const BAD_LINK: AppError = AppError::Unauthorized("This link is invalid, expired or already used.");

pub async fn verify(state: &AppState, token: &str) -> AppResult<()> {
    let done: Option<(Uuid, Uuid)> = sqlx::query_as(
        "WITH t AS (
             UPDATE verification_tokens SET used_at = now()
             WHERE token_hash = $1 AND kind = $2 AND used_at IS NULL AND expires_at > now() RETURNING user_id
         )
         UPDATE users SET email_verified = TRUE, updated_at = now() FROM t
         WHERE id = t.user_id AND deleted_at IS NULL RETURNING id, app_id",
    )
    .bind(crypto::hash_token(token))
    .bind(VERIFY)
    .fetch_optional(&state.db)
    .await?;
    let (user_id, app_id) = done.ok_or(BAD_LINK)?;
    tracing::info!(target: "authforge::audit", event = "email_verified", %app_id, %user_id);
    Ok(())
}

/// Whose password a reset link is for, without using the link up.
pub async fn reset_link_owner(state: &AppState, token: &str) -> AppResult<User> {
    let user: Option<User> = sqlx::query_as(
        concat!("SELECT ", user_columns!(), " FROM verification_tokens t JOIN users u ON u.id = t.user_id JOIN apps a ON a.id = u.app_id
         WHERE t.token_hash = $1 AND t.kind = $2 AND t.used_at IS NULL AND t.expires_at > now()
           AND u.deleted_at IS NULL AND a.deleted_at IS NULL"),
    )
    .bind(crypto::hash_token(token))
    .bind(RESET)
    .fetch_optional(&state.db)
    .await?;
    user.ok_or(BAD_LINK)
}

/// Sets a new password and signs the user out everywhere.
pub async fn reset(state: &AppState, token: &str, new_password: String) -> AppResult<()> {
    // Hashing is costly, so only a valid link gets that far.
    let user = reset_link_owner(state, token).await?;
    let hash = state
        .passwords
        .hash_new(new_password, vec![user.email.clone()])
        .await?;

    let mut tx = state.db.begin().await?;
    let used = sqlx::query(
        "UPDATE verification_tokens SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL",
    )
    .bind(crypto::hash_token(token))
    .execute(&mut *tx)
    .await?;
    if used.rows_affected() == 0 {
        return Err(BAD_LINK);
    }
    // Whoever opened the link reads that mailbox, so the address is confirmed too.
    sqlx::query("UPDATE users SET password_hash = $2, email_verified = TRUE, updated_at = now() WHERE id = $1")
        .bind(user.id)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    discard_tokens(&mut tx, user.id, RESET).await?;
    sessions::end_all(&mut tx, user.id, None).await?;
    tx.commit().await?;

    limits::LOGIN
        .clear(&state.db, &[&user.app_id.to_string(), &user.email])
        .await?;
    tracing::info!(target: "authforge::audit", event = "password_reset", app_id = %user.app_id, user_id = %user.id);
    notify_password_changed(state, &user).await;
    Ok(())
}

/// Makes the other links of this kind useless.
async fn discard_tokens(conn: &mut sqlx::PgConnection, user_id: Uuid, kind: &str) -> AppResult<()> {
    sqlx::query("UPDATE verification_tokens SET used_at = now() WHERE user_id = $1 AND kind = $2 AND used_at IS NULL")
        .bind(user_id)
        .bind(kind)
        .execute(conn)
        .await?;
    Ok(())
}
