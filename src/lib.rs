//! AuthForge: accounts and sessions for other applications.

pub mod config;
pub mod crypto;
pub mod email;
pub mod error;
pub mod extractors;
pub mod limits;
pub mod models;
pub mod router;
pub mod routes;
pub mod sessions;
pub mod state;
pub mod tokens;
pub mod validate;

use sqlx::migrate::Migrator;

/// The database schema. Applied at startup.
pub fn migrator() -> Migrator {
    let mut migrator = sqlx::migrate!("./migrations");
    // Going back to an earlier version must not fail on a newer schema.
    migrator.set_ignore_missing(true);
    migrator
}
