//! Limits on how often something may be tried. The counters live in the database, so
//! they hold across restarts and across instances.

use sqlx::PgPool;

use crate::crypto;
use crate::error::{AppError, AppResult};

pub struct Limit {
    name: &'static str,
    max: i32,
    window_secs: i32,
}

const fn limit(name: &'static str, max: i32, window_secs: i32) -> Limit {
    Limit {
        name,
        max,
        window_secs,
    }
}

const MINUTES: i32 = 60;
const HOUR: i32 = 60 * MINUTES;

/// Failed sign-ins for one address, whether or not it has an account.
pub const LOGIN: Limit = limit("login", 10, 15 * MINUTES);
/// Sign-ins from one end user's address: one password tried on many accounts.
pub const LOGIN_IP: Limit = limit("login-ip", 100, 15 * MINUTES);
pub const SIGNUP_IP: Limit = limit("signup-ip", 20, HOUR);
/// Reset emails to one address.
pub const FORGOT: Limit = limit("forgot", 5, HOUR);
pub const RESEND: Limit = limit("resend", 5, HOUR);
/// Wrong current passwords given by a signed-in user.
pub const REAUTH: Limit = limit("reauth", 10, 15 * MINUTES);

impl Limit {
    fn key(&self, who: &[&str]) -> String {
        crypto::hash_token(&format!("{}\n{}", self.name, who.join("\n")))
    }

    /// Counts an attempt, before it is carried out: attempts made at the same time
    /// can't all slip through.
    pub async fn take(&self, db: &PgPool, who: &[&str]) -> AppResult<()> {
        let (count, seconds): (i32, i32) = sqlx::query_as(
            "INSERT INTO rate_limits AS r (key, count, resets_at)
             VALUES ($1, 1, now() + $2 * interval '1 second')
             ON CONFLICT (key) DO UPDATE SET
                 count = CASE WHEN r.resets_at <= now() THEN 1 ELSE LEAST(r.count + 1, 1000000) END,
                 resets_at = CASE WHEN r.resets_at <= now() THEN EXCLUDED.resets_at ELSE r.resets_at END
             RETURNING count, CEIL(EXTRACT(EPOCH FROM resets_at - now()))::int",
        )
        .bind(self.key(who))
        .bind(self.window_secs as f64)
        .fetch_one(db)
        .await?;
        if count > self.max {
            tracing::warn!(target: "authforge::audit", event = "rate_limited", limit = self.name);
            return Err(AppError::RateLimited(seconds.max(1) as u64));
        }
        Ok(())
    }

    /// Forgets the attempts, after one that succeeded.
    pub async fn clear(&self, db: &PgPool, who: &[&str]) -> AppResult<()> {
        sqlx::query("DELETE FROM rate_limits WHERE key = $1")
            .bind(self.key(who))
            .execute(db)
            .await?;
        Ok(())
    }
}
