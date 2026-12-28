use serde::Serialize;
use time::serde::rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

/// The columns of [`App`] and [`User`], from tables called `a` and `u`. Queries name
/// them instead of using `*`, because Postgres rejects a prepared `SELECT *` once a
/// migration has added a column, and servers are running while that happens.
macro_rules! app_columns {
    () => {
        "a.id, a.name, a.secret_hash, a.previous_secret_hash, a.previous_secret_expires_at, \
         a.owner_email, a.verify_url, a.reset_url, a.created_at"
    };
}
macro_rules! user_columns {
    () => {
        "u.id, u.app_id, u.email, u.password_hash, u.email_verified, u.created_at, u.disabled_at"
    };
}
pub(crate) use {app_columns, user_columns};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct App {
    pub id: Uuid,
    pub name: String,
    pub secret_hash: String,
    pub previous_secret_hash: Option<String>,
    pub previous_secret_expires_at: Option<OffsetDateTime>,
    pub owner_email: String,
    pub verify_url: Option<String>,
    pub reset_url: Option<String>,
    pub created_at: OffsetDateTime,
}

/// An app as shown to the administrator.
#[derive(Debug, Serialize)]
pub struct AppInfo {
    pub app_id: Uuid,
    pub name: String,
    pub owner_email: String,
    pub verify_url: Option<String>,
    pub reset_url: Option<String>,
    #[serde(with = "rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<App> for AppInfo {
    fn from(app: App) -> Self {
        Self {
            app_id: app.id,
            name: app.name,
            owner_email: app.owner_email,
            verify_url: app.verify_url,
            reset_url: app.reset_url,
            created_at: app.created_at,
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    pub app_id: Uuid,
    pub email: String,
    pub password_hash: String,
    pub email_verified: bool,
    pub created_at: OffsetDateTime,
    pub disabled_at: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize)]
pub struct PublicUser {
    pub id: Uuid,
    pub app_id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub disabled: bool,
    #[serde(with = "rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<&User> for PublicUser {
    fn from(user: &User) -> Self {
        Self {
            id: user.id,
            app_id: user.app_id,
            email: user.email.clone(),
            email_verified: user.email_verified,
            disabled: user.disabled_at.is_some(),
            created_at: user.created_at,
        }
    }
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Session {
    pub id: Uuid,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    #[serde(with = "rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "rfc3339")]
    pub last_used_at: OffsetDateTime,
    /// Whether this is the session making the request.
    pub current: bool,
}
