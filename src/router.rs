use axum::routing::{get, post};
use axum::Router;

use crate::state::AppState;

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        // App management
        .route("/v1/apps", post(crate::routes::apps::register_app))
        .route("/v1/apps/rotate-secret", post(crate::routes::apps::rotate_secret))
        // Authentication lifecycle
        .route("/v1/auth/signup", post(crate::routes::auth::signup))
        .route("/v1/auth/login", post(crate::routes::auth::login))
        .route("/v1/auth/refresh", post(crate::routes::auth::refresh))
        .route("/v1/auth/logout", post(crate::routes::account::logout))
        .route("/v1/auth/logout-all", post(crate::routes::account::logout_all))
        // Account
        .route("/v1/auth/me", get(crate::routes::account::me))
        .route("/v1/auth/verify-email", get(crate::routes::account::verify_email))
        .route("/v1/auth/forgot-password", post(crate::routes::account::forgot_password))
        .route("/v1/auth/reset-password", post(crate::routes::account::reset_password))
        .with_state(state)
}

async fn health() -> &'static str {
    "ok"
}
