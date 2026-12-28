//! What an app does with its own users, from its server.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::extractors::{self, CurrentApp, Path, Query};
use crate::models::{user_columns, PublicUser, User};
use crate::sessions;
use crate::state::AppState;

const MAX_PAGE: i64 = 200;

#[derive(Deserialize)]
pub struct Filter {
    email: Option<String>,
    /// The `next` of the previous page.
    after: Option<Uuid>,
    limit: Option<i64>,
}

/// GET /v1/users
pub async fn list(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    Query(filter): Query<Filter>,
) -> AppResult<Json<serde_json::Value>> {
    let limit = filter.limit.unwrap_or(50);
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(AppError::Validation(format!("limit must be 1-{MAX_PAGE}")));
    }
    let users: Vec<User> = sqlx::query_as(concat!(
        "SELECT ",
        user_columns!(),
        " FROM users u WHERE app_id = $1 AND deleted_at IS NULL
           AND ($2::uuid IS NULL OR id > $2) AND ($3::text IS NULL OR email = $3)
         ORDER BY id LIMIT $4"
    ))
    .bind(app.id)
    .bind(filter.after)
    .bind(filter.email.map(|e| e.trim().to_lowercase()))
    .bind(limit)
    .fetch_all(&state.db)
    .await?;
    let next = users
        .last()
        .filter(|_| users.len() as i64 == limit)
        .map(|u| u.id);
    let users: Vec<PublicUser> = users.iter().map(Into::into).collect();
    Ok(Json(serde_json::json!({ "users": users, "next": next })))
}

/// GET /v1/users/{id}
pub async fn get(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    Path(id): Path<Uuid>,
) -> AppResult<Json<PublicUser>> {
    let user: Option<User> = sqlx::query_as(concat!(
        "SELECT ",
        user_columns!(),
        " FROM users u WHERE id = $1 AND app_id = $2 AND deleted_at IS NULL"
    ))
    .bind(id)
    .bind(app.id)
    .fetch_optional(&state.db)
    .await?;
    Ok(Json((&user.ok_or(AppError::NotFound("User"))?).into()))
}

#[derive(Deserialize)]
pub struct UpdateUser {
    disabled: bool,
}

/// PATCH /v1/users/{id} — disabling signs the user out everywhere, at once.
pub async fn update(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    Path(id): Path<Uuid>,
    extractors::Json(body): extractors::Json<UpdateUser>,
) -> AppResult<Json<PublicUser>> {
    let mut tx = state.db.begin().await?;
    let user: Option<User> = sqlx::query_as(
        concat!(
            "UPDATE users u SET disabled_at = CASE WHEN $3 THEN COALESCE(disabled_at, now()) END, updated_at = now()
         WHERE id = $1 AND app_id = $2 AND deleted_at IS NULL RETURNING ",
            user_columns!()
        ),
    )
    .bind(id)
    .bind(app.id)
    .bind(body.disabled)
    .fetch_optional(&mut *tx)
    .await?;
    let user = user.ok_or(AppError::NotFound("User"))?;
    if body.disabled {
        sessions::end_all(&mut tx, user.id, None).await?;
    }
    tx.commit().await?;
    tracing::info!(target: "authforge::audit", event = "user_updated", app_id = %app.id, user_id = %id, disabled = body.disabled);
    Ok(Json((&user).into()))
}

/// DELETE /v1/users/{id}
pub async fn delete(
    State(state): State<AppState>,
    CurrentApp(app): CurrentApp,
    Path(id): Path<Uuid>,
) -> AppResult<StatusCode> {
    let done = sqlx::query("DELETE FROM users WHERE id = $1 AND app_id = $2")
        .bind(id)
        .bind(app.id)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(AppError::NotFound("User"));
    }
    tracing::info!(target: "authforge::audit", event = "user_deleted", app_id = %app.id, user_id = %id);
    Ok(StatusCode::NO_CONTENT)
}
