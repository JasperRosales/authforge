//! Checks on what callers send.

use crate::error::{AppError, AppResult};

/// Trims and lowercases an address, and refuses what no mail server would accept.
pub fn email(raw: &str) -> AppResult<String> {
    let email = raw.trim().to_lowercase();
    if is_email(&email) {
        Ok(email)
    } else {
        Err(AppError::Validation("email is not valid".into()))
    }
}

fn is_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    let local_ok = (1..=64).contains(&local.len())
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .chars()
            .all(|c| c.is_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c));
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_alphanumeric() || c == '-')
    };
    local_ok && email.len() <= 254 && domain.contains('.') && domain.split('.').all(label_ok)
}

pub fn app_name(raw: &str) -> AppResult<String> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(AppError::Validation("name must be 1-100 characters".into()));
    }
    Ok(name.to_string())
}

pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_normalised_and_checked() {
        assert_eq!(
            email(" Ana.Cruz+news@Example.COM ").unwrap(),
            "ana.cruz+news@example.com"
        );
        assert!(email("josé@correo.example").is_ok());
        let long = format!("{}@example.com", "a".repeat(65));
        for bad in [
            "",
            "a",
            "a@",
            "@b.co",
            "a@b",
            "a@@b.co",
            "a@b..co",
            "a@-b.co",
            ".a@b.co",
            "a..b@c.co",
            "a b@c.co",
            "a@b.co\nbcc",
            "a\r\nb@c.co",
            "\"a\"@b.co",
            "a@b.co>",
            "a,b@c.co",
            &long,
        ] {
            assert!(email(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn app_names_have_no_line_breaks() {
        assert_eq!(app_name(" Todo ").unwrap(), "Todo");
        assert!(app_name("Todo\r\nBcc: x").is_err());
        assert!(app_name("  ").is_err());
    }
}
