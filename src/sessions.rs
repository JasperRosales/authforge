//! Signed-in devices and their refresh tokens.
//!
//! A refresh token works once. Each use replaces it with a new one in the same
//! session, and using an old one again means that it was copied: the session ends.
//! Every step that has to happen exactly once is a single SQL statement.

use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::extractors::Client;
use crate::models::{user_columns, PublicUser, User};
use crate::state::AppState;

#[derive(Serialize)]
pub struct AuthResponse {
    pub user: PublicUser,
    pub access_token: String,
    pub access_token_expires_at: i64,
    pub refresh_token: String,
    pub refresh_token_expires_at: i64,
    pub token_type: &'static str,
}

#[derive(FromRow)]
struct Started {
    #[sqlx(flatten)]
    user: User,
    session_id: Uuid,
}

/// A refresh token about to be stored; only its hash is.
struct NewToken {
    raw: String,
    hash: String,
    expires_at: OffsetDateTime,
}

impl NewToken {
    fn generate(state: &AppState) -> Self {
        let raw = crypto::generate_token(48);
        Self {
            hash: crypto::hash_token(&raw),
            raw,
            expires_at: OffsetDateTime::now_utc()
                + Duration::days(state.config.refresh_token_ttl_days),
        }
    }
}

/// Creates an account and its first session together. `None` if the address is taken.
pub async fn sign_up(
    state: &AppState,
    app_id: Uuid,
    email: &str,
    password_hash: &str,
    client: &Client,
) -> AppResult<Option<(User, AuthResponse)>> {
    let token = NewToken::generate(state);
    let started: Option<Started> = sqlx::query_as(
        concat!("WITH u AS (
             INSERT INTO users (app_id, email, password_hash) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING RETURNING *
         ), s AS (
             INSERT INTO sessions (user_id, app_id, ip, user_agent) SELECT id, app_id, $4, $5 FROM u RETURNING id
         ), t AS (
             INSERT INTO refresh_tokens (user_id, app_id, session_id, token_hash, expires_at)
             SELECT u.id, u.app_id, s.id, $6, $7 FROM u, s
         )
         SELECT ", user_columns!(), ", s.id AS session_id FROM u, s"),
    )
    .bind(app_id)
    .bind(email)
    .bind(password_hash)
    .bind(client.ip())
    .bind(client.user_agent())
    .bind(&token.hash)
    .bind(token.expires_at)
    .fetch_optional(&state.db)
    .await?;
    let Some(started) = started else {
        return Ok(None);
    };
    let user = started.user.clone();
    Ok(Some((user, respond(state, started, token).await?)))
}

/// Starts a session for a user whose password was just checked. The password is
/// compared once more here, so a sign-in with the old one can't slip in while a reset
/// is ending all sessions.
pub async fn start(state: &AppState, user: &User, client: &Client) -> AppResult<AuthResponse> {
    let token = NewToken::generate(state);
    let started: Option<Started> = sqlx::query_as(
        concat!("WITH u AS (
             SELECT * FROM users
             WHERE id = $1 AND password_hash = $2 AND disabled_at IS NULL AND deleted_at IS NULL FOR SHARE
         ), s AS (
             INSERT INTO sessions (user_id, app_id, ip, user_agent) SELECT id, app_id, $3, $4 FROM u RETURNING id
         ), t AS (
             INSERT INTO refresh_tokens (user_id, app_id, session_id, token_hash, expires_at)
             SELECT u.id, u.app_id, s.id, $5, $6 FROM u, s
         )
         SELECT ", user_columns!(), ", s.id AS session_id FROM u, s"),
    )
    .bind(user.id)
    .bind(&user.password_hash)
    .bind(client.ip())
    .bind(client.user_agent())
    .bind(&token.hash)
    .bind(token.expires_at)
    .fetch_optional(&state.db)
    .await?;
    respond(state, started.ok_or(AppError::InvalidCredentials)?, token).await
}

/// Exchanges a refresh token for a new pair.
pub async fn refresh(
    state: &AppState,
    app_id: Uuid,
    raw: &str,
    client: &Client,
) -> AppResult<AuthResponse> {
    let hash = crypto::hash_token(raw);
    if let Some(response) = rotate(state, app_id, &hash, client).await? {
        return Ok(response);
    }

    // It didn't work; find out why.
    #[derive(FromRow)]
    struct Refused {
        user_id: Uuid,
        session_id: Option<Uuid>,
        used: bool,
        expired: bool,
        session_ended: bool,
        disabled: bool,
    }
    let refused: Option<Refused> = sqlx::query_as(
        "SELECT t.user_id, t.session_id, t.revoked_at IS NOT NULL AS used, t.expires_at <= now() AS expired,
                s.revoked_at IS NOT NULL AS session_ended, u.disabled_at IS NOT NULL AS disabled
         FROM refresh_tokens t JOIN users u ON u.id = t.user_id LEFT JOIN sessions s ON s.id = t.session_id
         WHERE t.token_hash = $1 AND t.app_id = $2",
    )
    .bind(&hash)
    .bind(app_id)
    .fetch_optional(&state.db)
    .await?;
    let refused = refused.ok_or(AppError::Unauthorized("Invalid refresh token."))?;
    if refused.disabled {
        return Err(AppError::AccountDisabled);
    }
    if refused.session_ended {
        return Err(AppError::Unauthorized("This session has ended."));
    }
    if refused.used {
        tracing::warn!(target: "authforge::audit", event = "refresh_token_reused", %app_id, user_id = %refused.user_id);
        match refused.session_id {
            Some(id) => end(&state.db, id).await?,
            None => end_all(&mut *state.db.acquire().await?, refused.user_id, None).await?,
        }
        return Err(AppError::Unauthorized("Refresh token already used."));
    }
    if refused.expired {
        return Err(AppError::Unauthorized("Refresh token expired."));
    }
    if refused.session_id.is_none() {
        adopt(state, &hash).await?;
        if let Some(response) = rotate(state, app_id, &hash, client).await? {
            return Ok(response);
        }
    }
    Err(AppError::Unauthorized("Invalid refresh token."))
}

/// Replaces a valid refresh token. Of several attempts at once, exactly one gets a row.
async fn rotate(
    state: &AppState,
    app_id: Uuid,
    hash: &str,
    client: &Client,
) -> AppResult<Option<AuthResponse>> {
    let token = NewToken::generate(state);
    let started: Option<Started> = sqlx::query_as(
        concat!("WITH old AS (
             UPDATE refresh_tokens SET revoked_at = now()
             WHERE token_hash = $1 AND app_id = $2 AND session_id IS NOT NULL
               AND revoked_at IS NULL AND expires_at > now()
             RETURNING session_id, user_id
         ), live AS (
             UPDATE sessions s SET last_used_at = now(), ip = COALESCE($3, s.ip), user_agent = COALESCE($4, s.user_agent)
             FROM old JOIN users u ON u.id = old.user_id
             WHERE s.id = old.session_id AND s.revoked_at IS NULL AND u.disabled_at IS NULL AND u.deleted_at IS NULL
             RETURNING s.id, s.user_id, s.app_id
         ), new AS (
             INSERT INTO refresh_tokens (user_id, app_id, session_id, token_hash, expires_at)
             SELECT user_id, app_id, id, $5, $6 FROM live
         )
         SELECT ", user_columns!(), ", live.id AS session_id FROM live JOIN users u ON u.id = live.user_id"),
    )
    .bind(hash)
    .bind(app_id)
    .bind(client.ip())
    .bind(client.user_agent())
    .bind(&token.hash)
    .bind(token.expires_at)
    .fetch_optional(&state.db)
    .await?;
    match started {
        Some(started) => Ok(Some(respond(state, started, token).await?)),
        None => Ok(None),
    }
}

/// Gives a refresh token issued by version 0.1 a session. Can go once those tokens
/// have expired, REFRESH_TOKEN_TTL_DAYS after the upgrade.
async fn adopt(state: &AppState, hash: &str) -> AppResult<()> {
    sqlx::query(
        "WITH t AS (
             SELECT id, user_id, app_id, created_at FROM refresh_tokens
             WHERE token_hash = $1 AND session_id IS NULL AND revoked_at IS NULL FOR UPDATE
         ), s AS (
             INSERT INTO sessions (user_id, app_id, created_at) SELECT user_id, app_id, created_at FROM t RETURNING id
         )
         UPDATE refresh_tokens r SET session_id = s.id FROM t, s WHERE r.id = t.id",
    )
    .bind(hash)
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn respond(state: &AppState, started: Started, token: NewToken) -> AppResult<AuthResponse> {
    state.purge_if_due();
    let (access_token, access_token_expires_at) =
        state.keys.issue(&started.user, started.session_id).await?;
    Ok(AuthResponse {
        user: (&started.user).into(),
        access_token,
        access_token_expires_at,
        refresh_token: token.raw,
        refresh_token_expires_at: token.expires_at.unix_timestamp(),
        token_type: "Bearer",
    })
}

/// Ends the session a refresh token belongs to.
pub async fn end_by_token(state: &AppState, app_id: Uuid, raw: &str) -> AppResult<()> {
    sqlx::query(
        "WITH t AS (
             UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, now())
             WHERE token_hash = $1 AND app_id = $2 RETURNING session_id
         )
         UPDATE sessions SET revoked_at = now() WHERE id IN (SELECT session_id FROM t) AND revoked_at IS NULL",
    )
    .bind(crypto::hash_token(raw))
    .bind(app_id)
    .execute(&state.db)
    .await?;
    Ok(())
}

pub async fn end(db: &sqlx::PgPool, session_id: Uuid) -> AppResult<()> {
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
        .bind(session_id)
        .execute(db)
        .await?;
    Ok(())
}

/// Ends all sessions of a user, except maybe the one making the request. When this
/// follows a change to the user, run both in one transaction, the change first.
pub async fn end_all(
    conn: &mut PgConnection,
    user_id: Uuid,
    except: Option<Uuid>,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = now()
         WHERE user_id = $1 AND session_id IS NULL AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE sessions SET revoked_at = now()
         WHERE user_id = $1 AND revoked_at IS NULL AND id IS DISTINCT FROM $2",
    )
    .bind(user_id)
    .bind(except)
    .execute(&mut *conn)
    .await?;
    Ok(())
}
