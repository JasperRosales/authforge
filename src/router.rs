use std::any::Any;
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use tower_http::catch_panic::CatchPanicLayer;
use tracing::Instrument;

use crate::error::AppError;
use crate::routes::{account, apps, auth, pages, users};
use crate::state::AppState;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 32 * 1024;
const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/ready", get(ready))
        .route("/.well-known/jwks.json", get(jwks))
        // Apps
        .route("/v1/apps", post(apps::register).get(apps::list))
        .route("/v1/apps/rotate-secret", post(apps::rotate_own_secret))
        .route("/v1/apps/{id}", patch(apps::update).delete(apps::delete))
        .route("/v1/apps/{id}/rotate-secret", post(apps::rotate_secret))
        .route("/v1/signing-keys/rotate", post(apps::rotate_signing_key))
        // Signing in
        .route("/v1/auth/signup", post(auth::signup))
        .route("/v1/auth/login", post(auth::login))
        .route("/v1/auth/refresh", post(auth::refresh))
        .route("/v1/auth/logout", post(auth::logout))
        .route("/v1/auth/logout-all", post(auth::logout_all))
        // The user's own account
        .route("/v1/auth/me", get(account::me).delete(account::delete_me))
        .route("/v1/auth/sessions", get(account::list_sessions))
        .route("/v1/auth/sessions/{id}", delete(account::end_session))
        .route("/v1/auth/change-password", post(account::change_password))
        .route(
            "/v1/auth/resend-verification",
            post(account::resend_verification),
        )
        .route(
            "/v1/auth/verify-email",
            post(account::verify_email).get(pages::old_verify_link),
        )
        .route("/v1/auth/forgot-password", post(account::forgot_password))
        .route(
            "/v1/auth/reset-password",
            post(account::reset_password).get(pages::old_reset_link),
        )
        // An app's users
        .route("/v1/users", get(users::list))
        .route(
            "/v1/users/{id}",
            get(users::get).patch(users::update).delete(users::delete),
        )
        // Pages opened from emails
        .route(
            "/verify-email",
            get(pages::verify_form).post(pages::verify_submit),
        )
        .route(
            "/reset-password",
            get(pages::reset_form).post(pages::reset_submit),
        )
        .fallback(|| async { AppError::NotFound("Endpoint") })
        .method_not_allowed_fallback(|| async {
            AppError::Rejected {
                status: StatusCode::METHOD_NOT_ALLOWED,
                code: "method_not_allowed",
                message: "This endpoint doesn't support that method.".into(),
            }
        })
        .layer(CatchPanicLayer::custom(on_panic))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(from_fn_with_state(state.clone(), wrap))
        .with_state(state)
}

/// Whether this instance can serve requests. `/health` leaves the database alone, so
/// that probes don't keep a serverless one awake.
async fn ready(State(state): State<AppState>) -> Response {
    let query = sqlx::query("SELECT 1").execute(&state.db);
    match tokio::time::timeout(Duration::from_secs(3), query).await {
        Ok(Ok(_)) => "ok".into_response(),
        _ => AppError::Unavailable.into_response(),
    }
}

async fn jwks(State(state): State<AppState>) -> Response {
    (
        [(header::CACHE_CONTROL, "public, max-age=300")],
        Json(state.keys.jwks().await),
    )
        .into_response()
}

fn on_panic(panic: Box<dyn Any + Send>) -> Response {
    let text = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or(panic.downcast_ref::<&str>().copied());
    AppError::Internal(anyhow::anyhow!("panic: {}", text.unwrap_or("unknown"))).into_response()
}

/// Around every request: an id, a time limit, a log line and the security headers.
async fn wrap(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let started = Instant::now();
    let id = request
        .headers()
        .get(&REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            (1..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_string);
    let method: Method = request.method().clone();
    // Without the query: it can hold the token of an emailed link.
    let path = request.uri().path().to_string();
    let span = tracing::info_span!("request", %id);

    let mut response = async {
        let response = match tokio::time::timeout(REQUEST_TIMEOUT, next.run(request)).await {
            Ok(response) => response,
            Err(_) => AppError::Unavailable.into_response(),
        };
        if path != "/health" {
            let (status, ms) = (
                response.status().as_u16(),
                started.elapsed().as_millis() as u64,
            );
            tracing::info!(%method, path, status, ms);
        }
        response
    }
    .instrument(span)
    .await;

    let headers = response.headers_mut();
    if let Ok(id) = HeaderValue::from_str(&id) {
        headers.insert(REQUEST_ID, id);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    if state.config.is_https() {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    response
}
