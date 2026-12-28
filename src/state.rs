use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use sqlx::PgPool;
use time::OffsetDateTime;
use tokio_util::task::TaskTracker;

use crate::config::Config;
use crate::crypto::Passwords;
use crate::email::Mailer;
use crate::tokens::Keyring;

const PURGE_EVERY_SECS: i64 = 3600;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub config: Arc<Config>,
    pub keys: Arc<Keyring>,
    pub passwords: Arc<Passwords>,
    pub mailer: Mailer,
    /// Work that goes on after the response was sent.
    pub tasks: TaskTracker,
    purged_at: Arc<AtomicI64>,
}

impl AppState {
    /// Expects the database to be migrated.
    pub async fn new(db: PgPool, config: Config) -> anyhow::Result<Self> {
        let config = Arc::new(config);
        Ok(Self {
            keys: Arc::new(Keyring::open(db.clone(), config.clone()).await?),
            passwords: Arc::new(Passwords::new(config.password_min_length)?),
            mailer: Mailer::new(&config.email)?,
            tasks: TaskTracker::new(),
            purged_at: Arc::default(),
            db,
            config,
        })
    }

    /// Clears out expired rows, at most once an hour. Called when someone signs in or
    /// refreshes rather than by a timer, so an idle service lets its database sleep.
    pub fn purge_if_due(&self) {
        let (now, last) = (
            OffsetDateTime::now_utc().unix_timestamp(),
            self.purged_at.load(Ordering::Relaxed),
        );
        if now - last < PURGE_EVERY_SECS
            || self
                .purged_at
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let db = self.db.clone();
        self.tasks.spawn(async move {
            if let Err(e) = purge(&db).await {
                tracing::error!(error = ?e, "could not clear out expired rows");
            }
        });
    }

    /// Lets background work and outgoing email finish.
    pub async fn finish(&self) {
        self.tasks.close();
        self.tasks.wait().await;
        self.mailer.finish().await;
    }
}

/// Rows are kept a day longer than they are valid. A used refresh token stays until
/// it would have expired, because using it again must still be noticed.
pub async fn purge(db: &PgPool) -> sqlx::Result<()> {
    for sql in [
        "DELETE FROM refresh_tokens WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM sessions WHERE revoked_at < now() - interval '1 day'",
        "DELETE FROM sessions s WHERE last_used_at < now() - interval '1 day'
             AND NOT EXISTS (SELECT 1 FROM refresh_tokens t WHERE t.session_id = s.id)",
        "DELETE FROM verification_tokens WHERE expires_at < now() - interval '1 day'",
        "DELETE FROM rate_limits WHERE resets_at < now()",
    ] {
        sqlx::query(sql).execute(db).await?;
    }
    Ok(())
}
