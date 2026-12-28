//! Managing apps, for the operator of this service.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::extractors::{self, Admin, CurrentApp, Path};
use crate::models::{app_columns, App, AppInfo};
use crate::state::AppState;
use crate::{crypto, email, validate};

/// How long an old secret may go on working after a rotation.
const MAX_GRACE_MINUTES: u32 = 7 * 24 * 60;

#[derive(Serialize)]
pub struct AppSecret {
    app_id: Uuid,
    name: String,
    /// Only ever shown here; the database holds its SHA-256 hash.
    app_secret: String,
}

fn new_secret() -> String {
    // The prefix lets secret scanners spot one that was committed by accident.
    format!("af_live_{}", crypto::generate_token(32))
}

#[derive(Deserialize)]
pub struct RegisterApp {
    name: String,
    owner_email: String,
    verify_url: Option<String>,
    reset_url: Option<String>,
}

fn check_url(field: &str, url: Option<String>) -> AppResult<Option<String>> {
    if let Some(url) = &url {
        email::check_link_url(url).map_err(|e| AppError::Validation(format!("{field} {e}")))?;
    }
    Ok(url)
}

/// POST /v1/apps
pub async fn register(
    State(state): State<AppState>,
    _: Admin,
    extractors::Json(body): extractors::Json<RegisterApp>,
) -> AppResult<(StatusCode, Json<AppSecret>)> {
    let secret = new_secret();
    let app: App = sqlx::query_as(concat!(
        "INSERT INTO apps AS a (name, secret_hash, owner_email, verify_url, reset_url)
         VALUES ($1, $2, $3, $4, $5) RETURNING ",
        app_columns!()
    ))
    .bind(validate::app_name(&body.name)?)
    .bind(crypto::hash_token(&secret))
    .bind(validate::email(&body.owner_email)?)
    .bind(check_url("verify_url", body.verify_url)?)
    .bind(check_url("reset_url", body.reset_url)?)
    .fetch_one(&state.db)
    .await?;
    tracing::info!(target: "authforge::audit", event = "app_registered", app_id = %app.id);
    Ok((
        StatusCode::CREATED,
        Json(AppSecret {
            app_id: app.id,
            name: app.name,
            app_secret: secret,
        }),
    ))
}

/// GET /v1/apps
pub async fn list(State(state): State<AppState>, _: Admin) -> AppResult<Json<serde_json::Value>> {
    let apps: Vec<App> = sqlx::query_as(concat!(
        "SELECT ",
        app_columns!(),
        " FROM apps a WHERE deleted_at IS NULL ORDER BY created_at"
    ))
    .fetch_all(&state.db)
    .await?;
    let apps: Vec<AppInfo> = apps.into_iter().map(Into::into).collect();
    Ok(Json(serde_json::json!({ "apps": apps })))
}

/// Tells "leave it alone" (absent) from "remove it" (null).
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(d).map(Some)
}

#[derive(Deserialize)]
pub struct UpdateApp {
    name: Option<String>,
    owner_email: Option<String>,
    #[serde(default, deserialize_with = "present")]
    verify_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    reset_url: Option<Option<String>>,
}

/// PATCH /v1/apps/{id}
pub async fn update(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
    extractors::Json(body): extractors::Json<UpdateApp>,
) -> AppResult<Json<AppInfo>> {
    let (verify, reset) = (body.verify_url, body.reset_url);
    let app: Option<App> = sqlx::query_as(concat!(
        "UPDATE apps a SET name = COALESCE($2, name), owner_email = COALESCE($3, owner_email),
             verify_url = CASE WHEN $4 THEN $5 ELSE verify_url END,
             reset_url = CASE WHEN $6 THEN $7 ELSE reset_url END
         WHERE id = $1 AND deleted_at IS NULL RETURNING ",
        app_columns!()
    ))
    .bind(id)
    .bind(body.name.map(|n| validate::app_name(&n)).transpose()?)
    .bind(body.owner_email.map(|e| validate::email(&e)).transpose()?)
    .bind(verify.is_some())
    .bind(check_url("verify_url", verify.flatten())?)
    .bind(reset.is_some())
    .bind(check_url("reset_url", reset.flatten())?)
    .fetch_optional(&state.db)
    .await?;
    let app = app.ok_or(AppError::NotFound("App"))?;
    tracing::info!(target: "authforge::audit", event = "app_updated", app_id = %app.id);
    Ok(Json(app.into()))
}

/// DELETE /v1/apps/{id} — its credentials and all its users' tokens stop working at
/// once. The data stays in the database, in case this was a mistake.
pub async fn delete(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
) -> AppResult<StatusCode> {
    let done =
        sqlx::query("UPDATE apps SET deleted_at = now() WHERE id = $1 AND deleted_at IS NULL")
            .bind(id)
            .execute(&state.db)
            .await?;
    if done.rows_affected() == 0 {
        return Err(AppError::NotFound("App"));
    }
    tracing::warn!(target: "authforge::audit", event = "app_deleted", app_id = %id);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Rotation {
    #[serde(default)]
    grace_minutes: u32,
}

/// POST /v1/apps/rotate-secret — by the app itself.
pub async fn rotate_own_secret(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    body: Option<extractors::Json<Rotation>>,
) -> AppResult<Json<AppSecret>> {
    rotate(&state, app.id, body).await
}

/// POST /v1/apps/{id}/rotate-secret — by the operator, when an app lost its secret.
pub async fn rotate_secret(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
    body: Option<extractors::Json<Rotation>>,
) -> AppResult<Json<AppSecret>> {
    rotate(&state, id, body).await
}

async fn rotate(
    state: &AppState,
    id: Uuid,
    body: Option<extractors::Json<Rotation>>,
) -> AppResult<Json<AppSecret>> {
    let grace = body.map_or(0, |b| b.0.grace_minutes);
    if grace > MAX_GRACE_MINUTES {
        return Err(AppError::Validation(format!(
            "grace_minutes must be at most {MAX_GRACE_MINUTES}"
        )));
    }
    let secret = new_secret();
    let app: Option<App> = sqlx::query_as(concat!(
        "UPDATE apps a SET secret_hash = $2,
             previous_secret_hash = CASE WHEN $3 > 0 THEN secret_hash END,
             previous_secret_expires_at = CASE WHEN $3 > 0 THEN now() + $3 * interval '1 minute' END
         WHERE id = $1 AND deleted_at IS NULL RETURNING ",
        app_columns!()
    ))
    .bind(id)
    .bind(crypto::hash_token(&secret))
    .bind(grace as f64)
    .fetch_optional(&state.db)
    .await?;
    let app = app.ok_or(AppError::NotFound("App"))?;
    tracing::info!(target: "authforge::audit", event = "app_secret_rotated", app_id = %app.id, grace_minutes = grace);
    Ok(Json(AppSecret {
        app_id: app.id,
        name: app.name,
        app_secret: secret,
    }))
}

/// POST /v1/signing-keys/rotate
pub async fn rotate_signing_key(
    State(state): State<AppState>,
    _: Admin,
) -> AppResult<Json<serde_json::Value>> {
    let kid = state.keys.rotate().await?;
    tracing::info!(target: "authforge::audit", event = "signing_key_rotated", kid);
    Ok(Json(serde_json::json!({ "kid": kid })))
}
