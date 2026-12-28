//! Who is making a request, and request bodies with errors in our own format.

use std::net::IpAddr;

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, OptionalFromRequest, Request};
use axum::http::request::Parts;
use axum::http::HeaderMap;
use uuid::Uuid;

use crate::crypto;
use crate::error::{AppError, AppResult};
use crate::models::{app_columns, user_columns, App, User};
use crate::state::AppState;

#[derive(FromRequest)]
#[from_request(via(axum::Json), rejection(AppError))]
pub struct Json<T>(pub T);

impl<S: Send + Sync, T> OptionalFromRequest<S> for Json<T>
where
    axum::Json<T>: OptionalFromRequest<S, Rejection = JsonRejection>,
{
    type Rejection = AppError;

    async fn from_request(request: Request, state: &S) -> AppResult<Option<Self>> {
        let body = <axum::Json<T> as OptionalFromRequest<S>>::from_request(request, state).await?;
        Ok(body.map(|axum::Json(value)| Self(value)))
    }
}

#[derive(FromRequest)]
#[from_request(via(axum::Form), rejection(AppError))]
pub struct Form<T>(pub T);

#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(AppError))]
pub struct Path<T>(pub T);

#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(AppError))]
pub struct Query<T>(pub T);

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)?
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// The operator of this service, identified by `X-Admin-Key`.
pub struct Admin;

impl FromRequestParts<AppState> for Admin {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> AppResult<Self> {
        let key = state
            .config
            .admin_api_key
            .as_ref()
            .ok_or(AppError::Forbidden(
                "Managing apps is switched off. Set ADMIN_API_KEY on the server to use it.",
            ))?;
        let given = header(&parts.headers, "x-admin-key")
            .ok_or(AppError::Unauthorized("Missing X-Admin-Key header."))?;
        if !crypto::matches_hash(given, &crypto::hash_token(key)) {
            tracing::warn!(target: "authforge::audit", event = "admin_key_rejected");
            return Err(AppError::Unauthorized("Invalid admin key."));
        }
        Ok(Self)
    }
}

/// The app making a request, identified by `X-App-Id` and `X-App-Secret`.
pub struct CurrentApp(pub App);

impl FromRequestParts<AppState> for CurrentApp {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> AppResult<Self> {
        let id = app_id_header(&parts.headers)?
            .ok_or(AppError::Unauthorized("Missing X-App-Id header."))?;
        let secret = header(&parts.headers, "x-app-secret")
            .ok_or(AppError::Unauthorized("Missing X-App-Secret header."))?;

        let app: Option<App> = sqlx::query_as(concat!(
            "SELECT ",
            app_columns!(),
            " FROM apps a WHERE id = $1 AND deleted_at IS NULL"
        ))
        .bind(id)
        .fetch_optional(&state.db)
        .await?;
        let accepted = app.filter(|app| {
            let previous = app.previous_secret_hash.as_ref().filter(|_| {
                app.previous_secret_expires_at
                    .is_some_and(|until| until > time::OffsetDateTime::now_utc())
            });
            crypto::matches_hash(secret, &app.secret_hash)
                || previous.is_some_and(|h| crypto::matches_hash(secret, h))
        });
        accepted
            .map(Self)
            .ok_or(AppError::Unauthorized("Invalid app credentials."))
    }
}

fn app_id_header(headers: &HeaderMap) -> AppResult<Option<Uuid>> {
    let id = header(headers, "x-app-id").map(str::parse).transpose();
    id.map_err(|_| AppError::Unauthorized("X-App-Id must be a UUID."))
}

/// The end user behind an app's request. Apps call from their own servers, so without
/// these optional headers AuthForge can't tell their users apart. They are only read
/// together with [`CurrentApp`], which vouches for them.
#[derive(Default)]
pub struct Client {
    ip: Option<IpAddr>,
    user_agent: Option<String>,
}

impl Client {
    pub fn ip(&self) -> Option<String> {
        self.ip.map(|ip| ip.to_string())
    }

    pub fn user_agent(&self) -> Option<&str> {
        self.user_agent.as_deref()
    }

    /// What to count attempts by. One person usually holds a whole IPv6 /64.
    pub fn network(&self) -> Option<String> {
        self.ip.map(|ip| match ip.to_canonical() {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("{:x?}", &ip.segments()[..4]),
        })
    }
}

impl FromRequestParts<AppState> for Client {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> AppResult<Self> {
        let ip = header(&parts.headers, "x-end-user-ip")
            .map(str::parse)
            .transpose();
        Ok(Self {
            ip: ip.map_err(|_| {
                AppError::Validation("X-End-User-IP must be a single IP address".into())
            })?,
            user_agent: header(&parts.headers, "x-end-user-agent")
                .map(|v| v.chars().take(300).collect()),
        })
    }
}

/// A signed-in user, identified by a Bearer access token.
pub struct AuthedUser {
    pub user: User,
    pub session_id: Uuid,
}

impl FromRequestParts<AppState> for AuthedUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> AppResult<Self> {
        let token = header(&parts.headers, "authorization")
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token.trim())
            .ok_or(AppError::Unauthorized("Missing Bearer token."))?;
        let claims = state.keys.verify(token).await?;

        // An app that says who it is gets told when the token was meant for another one.
        if app_id_header(&parts.headers)?.is_some_and(|id| id != claims.aud) {
            return Err(AppError::Unauthorized(
                "This token was issued for a different app.",
            ));
        }
        let user: Option<User> = sqlx::query_as(concat!(
            "SELECT ",
            user_columns!(),
            " FROM sessions s JOIN users u ON u.id = s.user_id JOIN apps a ON a.id = u.app_id
             WHERE s.id = $1 AND s.user_id = $2 AND s.app_id = $3 AND s.revoked_at IS NULL
               AND u.deleted_at IS NULL AND u.disabled_at IS NULL AND a.deleted_at IS NULL"
        ))
        .bind(claims.sid)
        .bind(claims.sub)
        .bind(claims.aud)
        .fetch_optional(&state.db)
        .await?;
        let user = user.ok_or(AppError::Unauthorized("This session has ended."))?;
        Ok(Self {
            user,
            session_id: claims.sid,
        })
    }
}
