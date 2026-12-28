//! The pages behind the links in emails, for apps without pages of their own.
//!
//! Opening a link changes nothing: mail scanners open every link they see. Only
//! pressing the button does.

use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::email::link_with_token;
use crate::error::AppError;
use crate::extractors::{Form, Query};
use crate::state::AppState;
use crate::validate::escape_html;

use super::account;

/// No scripts, no other sites, no framing.
const POLICY: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const STYLE: &str = "\
:root{color-scheme:light dark;--bg:#f4f5f7;--card:#fff;--ink:#1b2130;--soft:#5b6472;--line:#c9ced8;--go:#1f5fd0;--bad:#b3261e}\
@media(prefers-color-scheme:dark){:root{--bg:#12151c;--card:#1c212b;--ink:#eceff4;--soft:#a5aebd;--line:#465063;--go:#2f6fe0;--bad:#ff8a80}}\
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;background:var(--bg);\
color:var(--ink);font:16px/1.5 system-ui,sans-serif}main{width:100%;max-width:400px;background:var(--card);padding:32px;border-radius:12px}\
h1{margin:0 0 8px;font-size:22px;line-height:1.3}p{margin:0 0 20px;color:var(--soft)}label{display:block;margin-bottom:6px;font-weight:600}\
input{width:100%;padding:10px 12px;margin-bottom:16px;font:inherit;color:inherit;background:transparent;border:1px solid var(--line);border-radius:8px}\
button{width:100%;padding:11px;font:inherit;font-weight:600;color:#fff;background:var(--go);border:0;border-radius:8px;cursor:pointer}\
:focus-visible{outline:3px solid var(--go);outline-offset:2px}.bad{color:var(--bad)}p:last-child{margin-bottom:0}";

fn page(status: StatusCode, title: &str, body: String) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex\">\
         <title>{title}</title><style>{STYLE}</style></head><body><main><h1>{title}</h1>{body}</main></body></html>"
    );
    let mut response = (status, Html(html)).into_response();
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(POLICY),
    );
    response
}

fn failure(error: AppError, advice: &str) -> Response {
    let status = error.status();
    if status.is_server_error() {
        // Logs the cause.
        let _ = error.into_response();
        return page(
            status,
            "Something went wrong",
            "<p>Please try again in a moment.</p>".into(),
        );
    }
    page(
        status,
        "This link doesn't work",
        format!("<p>It is invalid, has expired or was already used. {advice}</p>"),
    )
}

#[derive(Deserialize)]
pub struct Token {
    #[serde(default)]
    token: String,
}

/// GET /verify-email
pub async fn verify_form(Query(q): Query<Token>) -> Response {
    page(
        StatusCode::OK,
        "Confirm your email",
        format!(
            "<p>Press the button to confirm that this is your email address.</p>\
             <form method=\"post\" action=\"verify-email\"><input type=\"hidden\" name=\"token\" value=\"{}\">\
             <button>Confirm email</button></form>",
            escape_html(&q.token)
        ),
    )
}

/// POST /verify-email
pub async fn verify_submit(State(state): State<AppState>, Form(form): Form<Token>) -> Response {
    match account::verify(&state, &form.token).await {
        Ok(()) => page(
            StatusCode::OK,
            "Email confirmed",
            "<p>Thank you. You can close this page.</p>".into(),
        ),
        Err(e) => failure(e, "Ask for a new one in the app."),
    }
}

const RESET_ADVICE: &str = "Use \"forgot password\" in the app to get a new one.";

fn reset_page(
    state: &AppState,
    status: StatusCode,
    token: &str,
    problem: Option<&str>,
) -> Response {
    let problem =
        problem.map(|p| format!("<p class=\"bad\" role=\"alert\">{}</p>", escape_html(p)));
    page(
        status,
        "Choose a new password",
        format!(
            "{}<form method=\"post\" action=\"reset-password\"><input type=\"hidden\" name=\"token\" value=\"{}\">\
             <label for=\"p\">New password</label><input id=\"p\" name=\"new_password\" type=\"password\" \
             autocomplete=\"new-password\" minlength=\"{}\" required autofocus><button>Save password</button></form>",
            problem.unwrap_or_else(|| "<p>You will be signed out on all your devices.</p>".into()),
            escape_html(token),
            state.config.password_min_length,
        ),
    )
}

/// GET /reset-password
pub async fn reset_form(State(state): State<AppState>, Query(q): Query<Token>) -> Response {
    match account::reset_link_owner(&state, &q.token).await {
        Ok(_) => reset_page(&state, StatusCode::OK, &q.token, None),
        Err(e) => failure(e, RESET_ADVICE),
    }
}

#[derive(Deserialize)]
pub struct Reset {
    #[serde(default)]
    token: String,
    #[serde(default)]
    new_password: String,
}

/// POST /reset-password
pub async fn reset_submit(State(state): State<AppState>, Form(form): Form<Reset>) -> Response {
    match account::reset(&state, &form.token, form.new_password).await {
        Ok(()) => page(
            StatusCode::OK,
            "Password changed",
            "<p>You can now sign in with your new password.</p>".into(),
        ),
        Err(AppError::Validation(problem)) => {
            let sentence = format!("{}{}.", problem[..1].to_uppercase(), &problem[1..]);
            reset_page(
                &state,
                StatusCode::UNPROCESSABLE_ENTITY,
                &form.token,
                Some(&sentence),
            )
        }
        Err(e) => failure(e, RESET_ADVICE),
    }
}

/// GET /v1/auth/verify-email — where links pointed before version 0.2.
pub async fn old_verify_link(State(state): State<AppState>, Query(q): Query<Token>) -> Response {
    redirect(&state, "verify-email", &q.token)
}

/// GET /v1/auth/reset-password — likewise.
pub async fn old_reset_link(State(state): State<AppState>, Query(q): Query<Token>) -> Response {
    redirect(&state, "reset-password", &q.token)
}

fn redirect(state: &AppState, path: &str, token: &str) -> Response {
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return failure(AppError::Unauthorized(""), "");
    }
    let base = format!("{}/{path}", state.config.app_base_url);
    Redirect::to(&link_with_token(&base, token)).into_response()
}
