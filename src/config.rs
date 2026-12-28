//! Settings, read once at startup. A wrong value stops the server with a message
//! that names every problem, instead of silently running with a default.

use std::fmt::Display;
use std::str::FromStr;

use anyhow::bail;

pub struct Config {
    pub database_url: String,
    pub database_max_connections: u32,
    pub host: String,
    pub port: u16,
    /// Encrypts the token signing keys kept in the database.
    pub jwt_secret: String,
    pub jwt_issuer: String,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_days: i64,
    /// Public address of this service, without a trailing slash.
    pub app_base_url: String,
    /// Needed to manage apps. Without it, that part of the API is off.
    pub admin_api_key: Option<String>,
    pub password_min_length: usize,
    pub email: EmailConfig,
}

pub enum EmailConfig {
    /// No email is sent, so addresses can't be verified and passwords can't be reset.
    Off,
    /// Links are written to the log. For development only: they are credentials.
    Log,
    Smtp {
        url: String,
        from: String,
    },
    Resend {
        api_key: String,
        api_url: String,
        from: String,
    },
}

pub const RESEND_API_URL: &str = "https://api.resend.com/emails";
const MIN_SECRET_LEN: usize = 32;

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::load(|key| std::env::var(key).ok())
    }

    pub fn load(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let mut env = Reader {
            get,
            problems: Vec::new(),
        };

        let config = Self {
            database_url: env.required("DATABASE_URL"),
            database_max_connections: env.number("DATABASE_MAX_CONNECTIONS", 10, 1..=1000),
            host: env.text("HOST").unwrap_or_else(|| "127.0.0.1".into()),
            port: env.number("PORT", 8080, 0..=u16::MAX),
            jwt_secret: env.required("JWT_SECRET"),
            jwt_issuer: env.text("JWT_ISSUER").unwrap_or_else(|| "authforge".into()),
            access_token_ttl_secs: env.number("ACCESS_TOKEN_TTL_SECS", 900, 60..=86_400),
            refresh_token_ttl_days: env.number("REFRESH_TOKEN_TTL_DAYS", 30, 1..=365),
            app_base_url: env
                .text("APP_BASE_URL")
                .unwrap_or_else(|| "http://localhost:8080".into())
                .trim_end_matches('/')
                .to_string(),
            admin_api_key: env.text("ADMIN_API_KEY"),
            password_min_length: env.number("PASSWORD_MIN_LENGTH", 8, 8..=64),
            email: env.email(),
        };

        let mut problems = env.problems;
        let secret = &config.jwt_secret;
        if !secret.is_empty() && (secret.len() < MIN_SECRET_LEN || secret.starts_with("change-me"))
        {
            problems.push(format!(
                "JWT_SECRET must be a random value of at least {MIN_SECRET_LEN} characters. Make one with: openssl rand -base64 48"
            ));
        }
        if config
            .admin_api_key
            .as_ref()
            .is_some_and(|k| k.len() < MIN_SECRET_LEN)
        {
            problems.push(format!(
                "ADMIN_API_KEY must have at least {MIN_SECRET_LEN} characters"
            ));
        }
        if !config.app_base_url.starts_with("http://")
            && !config.app_base_url.starts_with("https://")
        {
            problems
                .push("APP_BASE_URL must start with https:// (or http:// for development)".into());
        }
        if !problems.is_empty() {
            bail!("invalid configuration:\n  - {}", problems.join("\n  - "));
        }
        Ok(config)
    }

    pub fn is_https(&self) -> bool {
        self.app_base_url.starts_with("https://")
    }
}

struct Reader<F> {
    get: F,
    problems: Vec<String>,
}

impl<F: Fn(&str) -> Option<String>> Reader<F> {
    /// A variable that is set to nothing counts as not set.
    fn text(&self, key: &str) -> Option<String> {
        (self.get)(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    fn required(&mut self, key: &str) -> String {
        self.text(key).unwrap_or_else(|| {
            self.problems.push(format!("{key} is required"));
            String::new()
        })
    }

    fn number<T>(&mut self, key: &str, default: T, range: std::ops::RangeInclusive<T>) -> T
    where
        T: FromStr + PartialOrd + Display + Copy,
    {
        let Some(raw) = self.text(key) else {
            return default;
        };
        match raw.parse::<T>() {
            Ok(value) if range.contains(&value) => value,
            _ => {
                self.problems.push(format!(
                    "{key} must be a number from {} to {}",
                    range.start(),
                    range.end()
                ));
                default
            }
        }
    }

    fn email(&mut self) -> EmailConfig {
        let (smtp, resend) = (self.text("SMTP_URL"), self.text("RESEND_API_KEY"));
        let log = self
            .text("EMAIL_LOG_LINKS")
            .is_some_and(|v| v == "true" || v == "1");
        if smtp.is_none() && resend.is_none() {
            return if log {
                EmailConfig::Log
            } else {
                EmailConfig::Off
            };
        }
        if smtp.is_some() && resend.is_some() {
            self.problems
                .push("set SMTP_URL or RESEND_API_KEY, not both".into());
        }
        let from = self.required("EMAIL_FROM");
        if !from.is_empty() && from.parse::<lettre::message::Mailbox>().is_err() {
            self.problems
                .push("EMAIL_FROM must look like: My App <no-reply@example.com>".into());
        }
        if let Some(url) = smtp {
            // Anything but a local test server gets the password and the links over TLS.
            let local = ["localhost", "127.0.0.1", "[::1]"].iter().any(|h| {
                let host = url
                    .rsplit('@')
                    .next()
                    .unwrap_or(&url)
                    .trim_start_matches("smtp://");
                host.strip_prefix(h)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/', '?']))
            });
            if url.starts_with("smtp://") && !local && !url.contains("tls=required") {
                self.problems.push(
                    "SMTP_URL must use TLS: start it with smtps://, or add ?tls=required".into(),
                );
            }
            return EmailConfig::Smtp { url, from };
        }
        EmailConfig::Resend {
            api_key: resend.unwrap_or_default(),
            api_url: RESEND_API_URL.into(),
            from,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn load(vars: &[(&str, &str)]) -> anyhow::Result<Config> {
        let base = [("DATABASE_URL", "postgres://db"), ("JWT_SECRET", SECRET)];
        Config::load(|key| {
            let found = vars.iter().chain(&base).find(|(k, _)| *k == key);
            found.map(|(_, v)| v.to_string())
        })
    }

    fn problem(vars: &[(&str, &str)]) -> String {
        load(vars).err().map(|e| e.to_string()).unwrap_or_default()
    }

    #[test]
    fn defaults_are_enough_to_start() {
        let config = load(&[("APP_BASE_URL", "https://auth.example.com/")]).unwrap();
        assert_eq!(config.port, 8080);
        assert_eq!(config.app_base_url, "https://auth.example.com");
        assert!(config.admin_api_key.is_none());
        assert!(matches!(config.email, EmailConfig::Off));
    }

    #[test]
    fn every_problem_is_reported_at_once() {
        let text = problem(&[
            ("JWT_SECRET", "short"),
            ("PORT", "http"),
            ("ADMIN_API_KEY", "admin"),
        ]);
        for name in ["JWT_SECRET", "PORT", "ADMIN_API_KEY"] {
            assert!(text.contains(name), "{text}");
        }
        assert!(problem(&[("DATABASE_URL", " ")]).contains("DATABASE_URL is required"));
        assert!(problem(&[(
            "JWT_SECRET",
            "change-me-to-a-long-random-string-at-least-32-chars"
        )])
        .contains("JWT_SECRET"));
    }

    #[test]
    fn email_needs_a_sender_and_tls() {
        assert!(problem(&[("RESEND_API_KEY", "re_1")]).contains("EMAIL_FROM is required"));
        let from = ("EMAIL_FROM", "App <no-reply@example.com>");
        assert!(problem(&[from, ("SMTP_URL", "smtp://u:p@mail.example.com:587")]).contains("TLS"));
        assert!(problem(&[from, ("SMTP_URL", "smtp://localhost.evil.com:25")]).contains("TLS"));
        assert!(load(&[
            from,
            ("SMTP_URL", "smtp://u:p@mail.example.com:587?tls=required")
        ])
        .is_ok());
        assert!(load(&[from, ("SMTP_URL", "smtps://u:p@mail.example.com")]).is_ok());
        assert!(load(&[from, ("SMTP_URL", "smtp://localhost:1025")]).is_ok());
    }
}
