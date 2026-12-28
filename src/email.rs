//! Outgoing email: verification links, reset links and security notices.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use lettre::message::{Mailbox, MultiPart};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use tokio::sync::Semaphore;
use tokio_util::task::TaskTracker;
use uuid::Uuid;

use crate::config::EmailConfig;
use crate::validate::escape_html;

/// Waits between attempts to deliver one message.
const RETRY_AFTER: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(10),
    Duration::from_secs(30),
];
/// More than this waiting means delivery is down; piling up more won't help.
const MAX_WAITING: usize = 1000;
const MAX_CONCURRENT: usize = 8;

#[derive(Debug, Clone)]
pub struct Email {
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: String,
    /// Logged in place of sending, when that is switched on.
    pub link: Option<String>,
}

enum Transport {
    Off,
    Log,
    Smtp {
        client: AsyncSmtpTransport<Tokio1Executor>,
        from: Mailbox,
    },
    Resend {
        client: reqwest::Client,
        api_key: String,
        api_url: String,
        from: String,
    },
}

#[derive(Clone)]
pub struct Mailer {
    transport: Arc<Transport>,
    slots: Arc<Semaphore>,
    tasks: TaskTracker,
}

impl Mailer {
    pub fn new(config: &EmailConfig) -> anyhow::Result<Self> {
        let transport = match config {
            EmailConfig::Off => {
                tracing::warn!("no email provider is set up: addresses can't be verified and passwords can't be reset");
                Transport::Off
            }
            EmailConfig::Log => {
                tracing::warn!(
                    "EMAIL_LOG_LINKS is on: the log contains links that give access to accounts"
                );
                Transport::Log
            }
            EmailConfig::Smtp { url, from } => Transport::Smtp {
                client: AsyncSmtpTransport::<Tokio1Executor>::from_url(url)
                    .context("SMTP_URL is not valid")?
                    .timeout(Some(Duration::from_secs(20)))
                    .build(),
                from: from.parse().context("EMAIL_FROM is not valid")?,
            },
            EmailConfig::Resend {
                api_key,
                api_url,
                from,
            } => Transport::Resend {
                client: reqwest::Client::builder()
                    .timeout(Duration::from_secs(20))
                    .build()?,
                api_key: api_key.clone(),
                api_url: api_url.clone(),
                from: from.clone(),
            },
        };
        Ok(Self {
            transport: Arc::new(transport),
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT)),
            tasks: TaskTracker::new(),
        })
    }

    pub fn is_off(&self) -> bool {
        matches!(*self.transport, Transport::Off)
    }

    /// Delivers in the background, trying again if the provider has a hiccup.
    pub fn send(&self, email: Email) {
        if self.is_off() {
            return;
        }
        if self.tasks.len() >= MAX_WAITING {
            tracing::error!(
                subject = email.subject,
                "email dropped: too many are waiting"
            );
            return;
        }
        let (transport, slots) = (self.transport.clone(), self.slots.clone());
        self.tasks.spawn(async move {
            // Lets the provider recognise a retry, so nobody gets the email twice.
            let id = Uuid::new_v4().to_string();
            for attempt in 0.. {
                let result = {
                    let _slot = slots.acquire().await;
                    transport.deliver(&email, &id).await
                };
                match (result, RETRY_AFTER.get(attempt)) {
                    (Ok(()), _) => break,
                    (Err(Failure::Temporary(e)), Some(wait)) => {
                        tracing::warn!(error = %e, subject = email.subject, "email not delivered yet, trying again");
                        tokio::time::sleep(*wait).await;
                    }
                    (Err(Failure::Temporary(e) | Failure::Permanent(e)), _) => {
                        tracing::error!(error = %e, subject = email.subject, "email could not be delivered");
                        break;
                    }
                }
            }
        });
    }

    /// Waits for messages on their way out, for as long as the caller allows.
    pub async fn finish(&self) {
        self.tasks.close();
        self.tasks.wait().await;
    }
}

enum Failure {
    Temporary(anyhow::Error),
    Permanent(anyhow::Error),
}

impl Transport {
    async fn deliver(&self, email: &Email, id: &str) -> Result<(), Failure> {
        match self {
            Self::Off => Ok(()),
            Self::Log => {
                if let Some(link) = &email.link {
                    tracing::info!(to = email.to, link, "{}", email.subject);
                }
                Ok(())
            }
            Self::Smtp { client, from } => {
                let message = email.to_message(from.clone()).map_err(Failure::Permanent)?;
                match client.send(message).await {
                    Ok(_) => Ok(()),
                    Err(e) if e.is_permanent() => Err(Failure::Permanent(e.into())),
                    Err(e) => Err(Failure::Temporary(e.into())),
                }
            }
            Self::Resend {
                client,
                api_key,
                api_url,
                from,
            } => {
                let body = serde_json::json!({
                    "from": from, "to": [email.to], "subject": email.subject,
                    "text": email.text, "html": email.html,
                });
                let request = client
                    .post(api_url)
                    .bearer_auth(api_key)
                    .header("Idempotency-Key", id)
                    .json(&body);
                let response = request
                    .send()
                    .await
                    .map_err(|e| Failure::Temporary(e.into()))?;
                let status = response.status();
                if status.is_success() {
                    return Ok(());
                }
                let reason: String = response
                    .text()
                    .await
                    .unwrap_or_default()
                    .chars()
                    .take(300)
                    .collect();
                let error = anyhow::anyhow!("provider answered {status}: {reason}");
                if status.is_server_error() || status.as_u16() == 429 {
                    Err(Failure::Temporary(error))
                } else {
                    Err(Failure::Permanent(error))
                }
            }
        }
    }
}

impl Email {
    fn to_message(&self, from: Mailbox) -> anyhow::Result<Message> {
        let to = Mailbox::new(None, self.to.parse().context("recipient address")?);
        let body = MultiPart::alternative_plain_html(self.text.clone(), self.html.clone());
        Ok(Message::builder()
            .from(from)
            .to(to)
            .subject(&self.subject)
            .multipart(body)?)
    }

    pub fn verify_address(to: &str, app: &str, link: String) -> Self {
        Self::new(
            to,
            format!("Confirm your email for {app}"),
            &format!(
                "Confirm that this is your email address to finish setting up your {app} account."
            ),
            Some(("Confirm email", link)),
            "The link works for 24 hours. If you didn't create this account, ignore this email.",
        )
    }

    pub fn reset_password(to: &str, app: &str, link: String) -> Self {
        Self::new(
            to,
            format!("Reset your {app} password"),
            &format!("Someone asked to reset the password of your {app} account."),
            Some(("Choose a new password", link)),
            "The link works once, for one hour. If this wasn't you, ignore this email: your password stays the same.",
        )
    }

    pub fn password_changed(to: &str, app: &str) -> Self {
        Self::new(
            to,
            format!("Your {app} password was changed"),
            &format!("The password of your {app} account was just changed, and other devices were signed out."),
            None,
            "If this wasn't you, use \"forgot password\" right away to take your account back.",
        )
    }

    fn new(
        to: &str,
        subject: String,
        intro: &str,
        action: Option<(&str, String)>,
        note: &str,
    ) -> Self {
        let mut text = format!("{intro}\n\n");
        let mut html = format!("<p>{}</p>", escape_html(intro));
        if let Some((label, link)) = &action {
            text += &format!("{label}: {link}\n\n");
            let href = escape_html(link);
            html += &format!(
                "<p><a href=\"{href}\" style=\"display:inline-block;padding:10px 18px;border-radius:6px;\
                 background:#1f5fd0;color:#ffffff;text-decoration:none\">{label}</a></p>\
                 <p style=\"color:#5b6472;font-size:13px\">Or open this address: {href}</p>"
            );
        }
        text += &format!("{note}\n");
        html += &format!(
            "<p style=\"color:#5b6472;font-size:13px\">{}</p>",
            escape_html(note)
        );
        let html = format!(
            "<div style=\"font-family:sans-serif;font-size:15px;line-height:1.5\">{html}</div>"
        );
        Self {
            to: to.into(),
            subject,
            text,
            html,
            link: action.map(|(_, link)| link),
        }
    }
}

/// `base?token=…`, or `&token=…` when the address already has parameters.
pub fn link_with_token(base: &str, token: &str) -> String {
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}token={token}")
}

/// Where an app may send its users: its own site over HTTPS, or a local one.
pub fn check_link_url(url: &str) -> anyhow::Result<()> {
    let parsed = reqwest::Url::parse(url).context("must be a full web address")?;
    let local = matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && local) {
        bail!("must start with https://");
    }
    if parsed.fragment().is_some() || !parsed.username().is_empty() || url.len() > 500 {
        bail!("must be a plain web address without a # part");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_names_cannot_inject_markup() {
        let email =
            Email::reset_password("a@b.co", "<img src=x>", "https://x.co/?a=1&token=t".into());
        assert!(email.html.contains("&lt;img src=x&gt;") && !email.html.contains("<img"));
        assert!(email.html.contains("https://x.co/?a=1&amp;token=t"));
        assert!(email.text.contains("https://x.co/?a=1&token=t"));
        assert!(email
            .to_message("App <no-reply@x.co>".parse().unwrap())
            .is_ok());
    }

    #[test]
    fn links_go_to_https_or_this_machine() {
        assert_eq!(
            link_with_token("https://x.co/v", "t"),
            "https://x.co/v?token=t"
        );
        assert_eq!(
            link_with_token("https://x.co/v?lang=en", "t"),
            "https://x.co/v?lang=en&token=t"
        );
        assert!(check_link_url("https://app.example.com/verify?lang=en").is_ok());
        assert!(check_link_url("http://localhost:3000/verify").is_ok());
        for bad in [
            "http://example.com",
            "javascript:alert(1)",
            "/verify",
            "https://x.co/#a",
            "https://u@x.co/",
        ] {
            assert!(check_link_url(bad).is_err(), "{bad}");
        }
    }
}
