use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use uuid::Uuid;

use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::extractors::CurrentApp;
use crate::models::App;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct RegisterAppRequest {
    pub name: String,
    pub owner_email: String,
}

#[derive(serde::Serialize)]
pub struct RegisterAppResponse {
    pub app_id: Uuid,
    pub name: String,
    /// Shown once — store it, we only keep its SHA-256 hash.
    pub app_secret: String,
}

/// POST /v1/apps — register a consuming application.
/// Intentionally open (bootstrap); protect this in production behind an admin credential.
pub async fn register_app(
    State(state): State<AppState>,
    Json(body): Json<RegisterAppRequest>,
) -> AppResult<(StatusCode, Json<RegisterAppResponse>)> {
    let name = body.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::Validation("name must be 1-100 characters".into()));
    }
    if !is_email(&body.owner_email) {
        return Err(AppError::Validation("owner_email is not a valid email".into()));
    }

    let secret = crypto::generate_token(32);
    let secret_hash = crypto::hash_token(&secret);

    let app = sqlx::query_as::<_, App>(
        "INSERT INTO apps (name, secret_hash, owner_email) VALUES ($1, $2, $3)
         RETURNING *",
    )
    .bind(name)
    .bind(secret_hash)
    .bind(body.owner_email.trim().to_lowercase())
    .fetch_one(&state.db)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterAppResponse {
            app_id: app.id,
            name: app.name,
            app_secret: secret,
        }),
    ))
}

/// POST /v1/apps/rotate-secret — rotate the calling app's secret.
pub async fn rotate_secret(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
) -> AppResult<Json<RegisterAppResponse>> {
    let secret = crypto::generate_token(32);
    let secret_hash = crypto::hash_token(&secret);

    let updated = sqlx::query_as::<_, App>(
        "UPDATE apps SET secret_hash = $2 WHERE id = $1 RETURNING *",
    )
    .bind(app.id)
    .bind(secret_hash)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(RegisterAppResponse {
        app_id: updated.id,
        name: updated.name,
        app_secret: secret,
    }))
}

pub fn is_email(s: &str) -> bool {
    let s = s.trim();
    match (s.find('@'), s.rfind('@')) {
        (Some(i), Some(j)) if i == j && i > 0 && j < s.len() - 1 => {
            s[i + 1..].contains('.') && !s[..i].is_empty()
        }
        _ => false,
    }
}
