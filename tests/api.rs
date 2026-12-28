//! End-to-end tests against a real Postgres. Each test gets a database of its own on
//! the server that DATABASE_URL points to:
//!
//!     DATABASE_URL=postgres://postgres@localhost/postgres cargo test

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use authforge::config::{Config, EmailConfig};
use authforge::router::build_router;
use authforge::state::{purge, AppState};
use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use futures_util::future::join_all;
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufStream};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

const ADMIN: &str = "test-admin-key-0123456789abcdef0123";
const SECRET: &str = "test-jwt-secret-0123456789abcdef0123";
const PASSWORD: &str = "tall ships sail west";
const NEW_PASSWORD: &str = "seven green lanterns";

/// Stands in for the mail server and keeps what it was sent.
#[derive(Clone, Default)]
struct Mailbox {
    emails: Arc<Mutex<Vec<Value>>>,
    ids: Arc<Mutex<Vec<String>>>,
    /// Turns this many messages away first.
    failures: Arc<Mutex<u32>>,
}

impl Mailbox {
    /// Returns the address for SMTP_URL.
    async fn start(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("smtp://{}", listener.local_addr().unwrap());
        let mail = self.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(mail.clone().talk(stream));
            }
        });
        url
    }

    /// As much SMTP as it takes to receive a message.
    async fn talk(self, stream: TcpStream) -> std::io::Result<()> {
        let mut stream = BufStream::new(stream);
        let mut answer = "220 test".to_string();
        loop {
            stream.write_all(format!("{answer}\r\n").as_bytes()).await?;
            stream.flush().await?;
            let mut line = String::new();
            if stream.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            answer = "250 ok".into();
            if line.trim() == "DATA" {
                stream.write_all(b"354 go\r\n").await?;
                stream.flush().await?;
                let mut message = Vec::new();
                while !message.ends_with(b"\r\n.\r\n") {
                    stream.read_until(b'\n', &mut message).await?;
                }
                if !self.receive(&message[..message.len() - 3]) {
                    answer = "451 try again later".into();
                }
            }
        }
    }

    fn receive(&self, raw: &[u8]) -> bool {
        let email = mail_parser::MessageParser::default().parse(raw).unwrap();
        let id = email.message_id().unwrap().to_string();
        assert!(id.ends_with("@example.com"));
        self.ids.lock().unwrap().push(id);
        let mut failures = self.failures.lock().unwrap();
        if *failures > 0 {
            *failures -= 1;
            return false;
        }
        let address = |a: Option<&mail_parser::Address>| {
            a.and_then(|a| a.first()?.address()).unwrap().to_string()
        };
        self.emails.lock().unwrap().push(json!({
            "from": address(email.from()), "to": address(email.to()), "subject": email.subject(),
            "text": email.body_text(0), "html": email.body_html(0),
        }));
        true
    }

    /// Takes out the first email with this in its subject.
    fn take(&self, subject: &str) -> Option<Value> {
        let mut emails = self.emails.lock().unwrap();
        let wanted = |e: &Value| e["subject"].as_str().unwrap().contains(subject);
        emails.iter().position(wanted).map(|i| emails.remove(i))
    }

    /// Waits for that email.
    async fn next(&self, subject: &str) -> Value {
        for _ in 0..400 {
            if let Some(email) = self.take(subject) {
                return email;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no email about {subject:?}");
    }

    async fn token(&self, subject: &str) -> String {
        let email = self.next(subject).await;
        let text = email["text"].as_str().unwrap();
        text.split("token=")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_string()
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
    json: Value,
}

impl Reply {
    #[track_caller]
    fn expect(self, status: u16) -> Value {
        assert_eq!(self.status.as_u16(), status, "{}", self.text);
        self.json
    }

    #[track_caller]
    fn refused(self, status: u16, code: &str) -> Value {
        assert_eq!(
            (self.status.as_u16(), self.json["error"]["code"].as_str()),
            (status, Some(code)),
            "{}",
            self.text
        );
        self.json
    }
}

#[derive(Clone)]
struct Api {
    router: Router,
    state: AppState,
    mail: Mailbox,
}

struct Call<'a> {
    api: &'a Api,
    request: axum::http::request::Builder,
    body: Body,
}

impl Call<'_> {
    fn header(mut self, name: &str, value: impl ToString) -> Self {
        self.request = self.request.header(name, value.to_string());
        self
    }

    fn app(self, app: &Value) -> Self {
        let (id, secret) = (
            app["app_id"].as_str().unwrap(),
            app["app_secret"].as_str().unwrap(),
        );
        self.header("x-app-id", id).header("x-app-secret", secret)
    }

    fn admin(self) -> Self {
        self.header("x-admin-key", ADMIN)
    }

    /// Accepts a sign-in response or a bare token.
    fn user(self, session: &Value) -> Self {
        let token = session["access_token"]
            .as_str()
            .or(session.as_str())
            .unwrap();
        self.header("authorization", format!("Bearer {token}"))
    }

    fn json(mut self, body: Value) -> Self {
        self = self.header("content-type", "application/json");
        self.body = body.to_string().into();
        self
    }

    fn raw(mut self, content_type: &str, body: &str) -> Self {
        self = self.header("content-type", content_type);
        self.body = body.to_string().into();
        self
    }

    async fn send(self) -> Reply {
        let response = self
            .api
            .router
            .clone()
            .oneshot(self.request.body(self.body).unwrap())
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        let text =
            String::from_utf8(axum::body::to_bytes(body, 1 << 20).await.unwrap().into()).unwrap();
        let json = serde_json::from_str(&text).unwrap_or(Value::Null);
        Reply {
            status: parts.status,
            headers: parts.headers,
            text,
            json,
        }
    }
}

fn config(email: EmailConfig) -> Config {
    let vars = [
        ("DATABASE_URL", "unused"),
        ("JWT_SECRET", SECRET),
        ("ADMIN_API_KEY", ADMIN),
    ];
    let mut config = Config::load(|k| {
        vars.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.to_string())
    })
    .unwrap();
    config.app_base_url = "https://auth.example.com".into();
    config.email = email;
    config
}

impl Api {
    async fn new(db: PgPool) -> Self {
        let mail = Mailbox::default();
        let url = mail.start().await;
        let from = "Auth <no-reply@example.com>".to_string();
        Self::with(db, config(EmailConfig::Smtp { url, from }), mail).await
    }

    async fn with(db: PgPool, config: Config, mail: Mailbox) -> Self {
        let state = AppState::new(db, config).await.unwrap();
        Self {
            router: build_router(state.clone()),
            state,
            mail,
        }
    }

    fn call(&self, method: Method, path: &str) -> Call<'_> {
        Call {
            api: self,
            request: Request::builder().method(method).uri(path),
            body: Body::empty(),
        }
    }

    fn get(&self, path: &str) -> Call<'_> {
        self.call(Method::GET, path)
    }

    fn post(&self, path: &str) -> Call<'_> {
        self.call(Method::POST, path)
    }

    async fn app(&self, name: &str) -> Value {
        let body = json!({ "name": name, "owner_email": "dev@example.com" });
        self.post("/v1/apps")
            .admin()
            .json(body)
            .send()
            .await
            .expect(201)
    }

    async fn signup(&self, app: &Value, email: &str) -> Value {
        let body = json!({ "email": email, "password": PASSWORD });
        self.post("/v1/auth/signup")
            .app(app)
            .json(body)
            .send()
            .await
            .expect(201)
    }

    async fn login(&self, app: &Value, email: &str, password: &str) -> Reply {
        let body = json!({ "email": email, "password": password });
        self.post("/v1/auth/login").app(app).json(body).send().await
    }

    async fn refresh(&self, app: &Value, session: &Value) -> Reply {
        let body = json!({ "refresh_token": session["refresh_token"] });
        self.post("/v1/auth/refresh")
            .app(app)
            .json(body)
            .send()
            .await
    }

    async fn me(&self, session: &Value) -> Reply {
        self.get("/v1/auth/me").user(session).send().await
    }

    async fn forgot(&self, app: &Value, email: &str) -> Reply {
        self.post("/v1/auth/forgot-password")
            .app(app)
            .json(json!({ "email": email }))
            .send()
            .await
    }
}

// ---- Apps ----

#[sqlx::test]
async fn only_the_operator_manages_apps(db: PgPool) {
    let api = Api::new(db.clone()).await;
    let body = json!({ "name": "Todo", "owner_email": "dev@example.com" });
    api.post("/v1/apps")
        .json(body.clone())
        .send()
        .await
        .refused(401, "unauthorized");
    api.post("/v1/apps")
        .header("x-admin-key", "guess")
        .json(body.clone())
        .send()
        .await
        .refused(401, "unauthorized");
    let app = api.app("Todo").await;
    assert!(app["app_secret"].as_str().unwrap().starts_with("af_live_"));
    let listed = api.get("/v1/apps").admin().send().await;
    assert!(!listed.text.contains("secret"), "{}", listed.text);
    assert_eq!(listed.expect(200)["apps"][0]["name"], "Todo");

    // Without a key on the server, nobody gets in.
    let mut closed = config(EmailConfig::Off);
    closed.admin_api_key = None;
    let closed = Api::with(db, closed, Mailbox::default()).await;
    closed
        .post("/v1/apps")
        .admin()
        .json(body)
        .send()
        .await
        .refused(403, "forbidden");
}

#[sqlx::test]
async fn apps_can_be_changed_and_deleted(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    let ada = api.signup(&app, "ada@example.com").await;
    let path = format!("/v1/apps/{}", app["app_id"].as_str().unwrap());
    let change = |body| api.call(Method::PATCH, &path).admin().json(body).send();

    let info = change(json!({ "name": "Tasks", "reset_url": "https://tasks.example.com/reset" }))
        .await
        .expect(200);
    assert_eq!(
        (&info["name"], &info["owner_email"]),
        (&json!("Tasks"), &json!("dev@example.com"))
    );
    let info = change(json!({ "verify_url": "https://tasks.example.com/v" }))
        .await
        .expect(200);
    assert_eq!(info["reset_url"], "https://tasks.example.com/reset");
    assert_eq!(
        change(json!({ "reset_url": null })).await.expect(200)["reset_url"],
        Value::Null
    );
    change(json!({ "reset_url": "javascript:alert(1)" }))
        .await
        .refused(422, "validation_error");

    api.call(Method::DELETE, &path)
        .send()
        .await
        .refused(401, "unauthorized");
    api.call(Method::DELETE, &path)
        .admin()
        .send()
        .await
        .expect(204);
    api.call(Method::DELETE, &path)
        .admin()
        .send()
        .await
        .refused(404, "not_found");
    api.login(&app, "ada@example.com", PASSWORD)
        .await
        .refused(401, "unauthorized");
    api.me(&ada).await.refused(401, "unauthorized");
}

#[sqlx::test]
async fn secrets_rotate_with_or_without_overlap(db: PgPool) {
    let api = Api::new(db.clone()).await;
    let old = api.app("Todo").await;
    let works =
        async |app: &Value| api.get("/v1/users").app(app).send().await.status == StatusCode::OK;

    let second = api
        .post("/v1/apps/rotate-secret")
        .app(&old)
        .send()
        .await
        .expect(200);
    assert!(works(&second).await && !works(&old).await);

    let path = format!("/v1/apps/{}/rotate-secret", old["app_id"].as_str().unwrap());
    let third = api
        .post(&path)
        .admin()
        .json(json!({ "grace_minutes": 60 }))
        .send()
        .await
        .expect(200);
    assert!(works(&third).await && works(&second).await && !works(&old).await);
    sqlx::query("UPDATE apps SET previous_secret_expires_at = now()")
        .execute(&db)
        .await
        .unwrap();
    assert!(works(&third).await && !works(&second).await);
    api.post(&path)
        .admin()
        .json(json!({ "grace_minutes": 99999 }))
        .send()
        .await
        .refused(422, "validation_error");
}

// ---- Signing in ----

#[sqlx::test]
async fn sign_up_and_sign_in(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    let ada = api.signup(&app, " Ada@Example.com ").await;
    assert_eq!(ada["user"]["email"], "ada@example.com");
    assert_eq!(ada["user"]["email_verified"], false);
    assert!(!ada.to_string().contains("argon2"));
    let me = api.me(&ada).await.expect(200);
    assert_eq!(
        (&me["id"], &me["app_id"]),
        (&ada["user"]["id"], &app["app_id"])
    );

    let again = api
        .login(&app, "ADA@example.com", PASSWORD)
        .await
        .expect(200);
    assert_ne!(again["refresh_token"], ada["refresh_token"]);
    api.login(&app, "ada@example.com", "wrong")
        .await
        .refused(401, "invalid_credentials");
    let unknown = api
        .login(&app, "bob@example.com", PASSWORD)
        .await
        .refused(401, "invalid_credentials");
    let malformed = api
        .login(&app, "not an email", PASSWORD)
        .await
        .refused(401, "invalid_credentials");
    assert_eq!(unknown, malformed);

    for (email, password) in [
        ("bob", PASSWORD),
        ("a@b.co\nBcc: c@d.co", PASSWORD),
        ("bob@example.com", "password"),
    ] {
        let body = json!({ "email": email, "password": password });
        api.post("/v1/auth/signup")
            .app(&app)
            .json(body)
            .send()
            .await
            .refused(422, "validation_error");
    }
}

#[sqlx::test]
async fn one_address_signs_up_once_even_in_a_race(db: PgPool) {
    let api = Api::new(db).await;
    let (app, other) = (api.app("Todo").await, api.app("Notes").await);
    let attempt = || async {
        let body = json!({ "email": "ada@example.com", "password": PASSWORD });
        api.post("/v1/auth/signup")
            .app(&app)
            .json(body)
            .send()
            .await
            .status
            .as_u16()
    };
    let mut statuses = join_all((0..6).map(|_| attempt())).await;
    statuses.sort();
    assert_eq!(statuses, [201, 409, 409, 409, 409, 409]);
    api.signup(&other, "ada@example.com").await;
}

#[sqlx::test]
async fn guessing_is_slowed_down(db: PgPool) {
    let api = Api::new(db.clone()).await;
    let app = api.app("Todo").await;
    api.signup(&app, "ada@example.com").await;

    // Signing in often is fine, and a success clears earlier mistakes.
    for _ in 0..3 {
        for _ in 0..4 {
            api.login(&app, "ada@example.com", "wrong")
                .await
                .refused(401, "invalid_credentials");
        }
        api.login(&app, "ada@example.com", PASSWORD)
            .await
            .expect(200);
    }
    // Guesses made all at once don't get past the limit, whether or not the account exists.
    for email in ["ada@example.com", "nobody@example.com"] {
        let replies = join_all((0..25).map(|_| api.login(&app, email, "wrong"))).await;
        assert_eq!(
            replies.iter().filter(|r| r.status == 401).count(),
            10,
            "{email}"
        );
        let blocked = api.login(&app, email, PASSWORD).await;
        let wait: u64 = blocked.headers[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=900).contains(&wait));
        blocked.refused(429, "rate_limited");
    }
    // Others aren't affected, and the wait ends.
    api.signup(&app, "bob@example.com").await;
    api.login(&app, "bob@example.com", PASSWORD)
        .await
        .expect(200);
    sqlx::query("UPDATE rate_limits SET resets_at = now()")
        .execute(&db)
        .await
        .unwrap();
    api.login(&app, "ada@example.com", PASSWORD)
        .await
        .expect(200);
}

#[sqlx::test]
async fn one_password_on_many_accounts_is_noticed_by_address(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    let attempt = |i: usize, ip: &'static str| {
        let body = json!({ "email": format!("user{i}@example.com"), "password": "guess" });
        api.post("/v1/auth/login")
            .app(&app)
            .header("x-end-user-ip", ip)
            .json(body)
            .send()
    };
    let replies = join_all((0..104).map(|i| attempt(i, "203.0.113.9"))).await;
    assert_eq!(replies.iter().filter(|r| r.status == 429).count(), 4);
    attempt(200, "::ffff:203.0.113.9")
        .await
        .refused(429, "rate_limited");
    attempt(201, "203.0.113.10")
        .await
        .refused(401, "invalid_credentials");
    attempt(202, "203.0.113.9, 10.0.0.1")
        .await
        .refused(422, "validation_error");
}

#[sqlx::test]
async fn an_unknown_address_takes_as_long_as_a_wrong_password(db: PgPool) {
    let api = Api::new(db.clone()).await;
    let app = api.app("Todo").await;
    api.signup(&app, "ada@example.com").await;
    let mut times = [Vec::new(), Vec::new()];
    for _ in 0..15 {
        for (i, email) in ["ada@example.com", "nobody@example.com"].iter().enumerate() {
            sqlx::query("DELETE FROM rate_limits")
                .execute(&db)
                .await
                .unwrap();
            let started = Instant::now();
            api.login(&app, email, "wrong")
                .await
                .refused(401, "invalid_credentials");
            times[i].push(started.elapsed());
        }
    }
    let [known, unknown] = times.map(|mut t| {
        t.sort();
        t[t.len() / 2].as_secs_f64()
    });
    let ratio = unknown / known;
    assert!(
        (0.6..1.6).contains(&ratio),
        "known {known:.4}s, unknown {unknown:.4}s"
    );
}

// ---- Sessions ----

#[sqlx::test]
async fn a_refresh_token_works_once(db: PgPool) {
    let api = Api::new(db).await;
    let (app, other) = (api.app("Todo").await, api.app("Notes").await);
    let first = api.signup(&app, "ada@example.com").await;
    let elsewhere = api
        .login(&app, "ada@example.com", PASSWORD)
        .await
        .expect(200);

    // Another app can neither use it nor use it up.
    api.refresh(&other, &first)
        .await
        .refused(401, "unauthorized");
    let second = api.refresh(&app, &first).await.expect(200);
    assert_eq!(second["user"]["id"], first["user"]["id"]);
    api.me(&second).await.expect(200);
    let third = api.refresh(&app, &second).await.expect(200);

    // Using an old one again ends that session, but no other.
    api.refresh(&app, &first).await.refused(401, "unauthorized");
    api.refresh(&app, &third).await.refused(401, "unauthorized");
    api.me(&third).await.refused(401, "unauthorized");
    api.refresh(&app, &elsewhere).await.expect(200);
}

#[sqlx::test]
async fn a_refresh_token_works_once_even_in_a_race(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    let mut session = api.signup(&app, "ada@example.com").await;
    for _ in 0..8 {
        let replies = join_all((0..8).map(|_| api.refresh(&app, &session))).await;
        assert_eq!(replies.iter().filter(|r| r.status == 200).count(), 1);
        session = api
            .login(&app, "ada@example.com", PASSWORD)
            .await
            .expect(200);
    }
}

#[sqlx::test]
async fn expired_refresh_tokens_are_refused_and_cleared(db: PgPool) {
    let api = Api::new(db.clone()).await;
    let app = api.app("Todo").await;
    let old = api.signup(&app, "ada@example.com").await;
    sqlx::query("UPDATE refresh_tokens SET expires_at = now() - interval '1 hour'")
        .execute(&db)
        .await
        .unwrap();
    api.refresh(&app, &old).await.refused(401, "unauthorized");

    let current = api
        .login(&app, "ada@example.com", PASSWORD)
        .await
        .expect(200);
    let current = api.refresh(&app, &current).await.expect(200);
    sqlx::query(
        "UPDATE refresh_tokens SET expires_at = now() - interval '2 days' WHERE expires_at < now()",
    )
    .execute(&db)
    .await
    .unwrap();
    sqlx::query("UPDATE sessions SET last_used_at = now() - interval '2 days'")
        .execute(&db)
        .await
        .unwrap();
    purge(&db).await.unwrap();
    let left: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM refresh_tokens)",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(left, (1, 2));
    api.refresh(&app, &current).await.expect(200);
}

#[sqlx::test]
async fn signing_out_ends_access_at_once(db: PgPool) {
    let api = Api::new(db).await;
    let (app, other) = (api.app("Todo").await, api.app("Notes").await);
    let (a, b) = (
        api.signup(&app, "ada@example.com").await,
        api.login(&app, "ada@example.com", PASSWORD).await.json,
    );
    let logout = |app: Value, session: Value| {
        let body = json!({ "refresh_token": session["refresh_token"] });
        let call = api.post("/v1/auth/logout").app(&app).json(body);
        async move { call.send().await.expect(200) }
    };
    logout(other, a.clone()).await;
    api.me(&a).await.expect(200);
    logout(app.clone(), a.clone()).await;
    api.me(&a).await.refused(401, "unauthorized");
    api.refresh(&app, &a).await.refused(401, "unauthorized");
    api.me(&b).await.expect(200);

    api.post("/v1/auth/logout-all")
        .user(&b)
        .send()
        .await
        .expect(200);
    api.me(&b).await.refused(401, "unauthorized");
    api.refresh(&app, &b).await.refused(401, "unauthorized");
}

#[sqlx::test]
async fn users_see_and_end_their_sessions(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    let laptop = api.signup(&app, "ada@example.com").await;
    let body = json!({ "email": "ada@example.com", "password": PASSWORD });
    let phone = api.post("/v1/auth/login").app(&app).json(body);
    let phone = phone
        .header("x-end-user-ip", "203.0.113.9")
        .header("x-end-user-agent", "Phone")
        .send()
        .await
        .expect(200);
    let eve = api.signup(&app, "eve@example.com").await;

    let list = api
        .get("/v1/auth/sessions")
        .user(&laptop)
        .send()
        .await
        .expect(200);
    let list = list["sessions"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    let (current, others): (Vec<_>, Vec<_>) = list.iter().partition(|s| s["current"] == true);
    assert_eq!(
        (current.len(), &others[0]["ip"], &others[0]["user_agent"]),
        (1, &json!("203.0.113.9"), &json!("Phone"))
    );

    let path = format!("/v1/auth/sessions/{}", others[0]["id"].as_str().unwrap());
    api.call(Method::DELETE, &path)
        .user(&eve)
        .send()
        .await
        .refused(404, "not_found");
    api.call(Method::DELETE, &path)
        .user(&laptop)
        .send()
        .await
        .expect(204);
    api.me(&phone).await.refused(401, "unauthorized");
    api.me(&laptop).await.expect(200);
}

// ---- Tokens ----

#[sqlx::test]
async fn tokens_belong_to_one_app(db: PgPool) {
    let api = Api::new(db).await;
    let (app, other) = (api.app("Todo").await, api.app("Notes").await);
    let ada = api.signup(&app, "ada@example.com").await;
    let me = |app: &Value| {
        api.get("/v1/auth/me")
            .user(&ada)
            .header("x-app-id", app["app_id"].as_str().unwrap())
            .send()
    };
    me(&app).await.expect(200);
    me(&other).await.refused(401, "unauthorized");
}

#[sqlx::test]
async fn tokens_are_signed_with_published_keys(db: PgPool) {
    use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
    let api = Api::new(db.clone()).await;
    let app = api.app("Todo").await;
    let ada = api.signup(&app, "ada@example.com").await;
    let token = ada["access_token"].as_str().unwrap();

    // What an app does to check a token by itself.
    let check = async |token: &str| {
        let jwks = api.get("/.well-known/jwks.json").send().await.expect(200);
        let kid = decode_header(token).unwrap().kid.unwrap();
        let key = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kid"] == kid.as_str())
            .unwrap()
            .clone();
        assert!(key.get("d").is_none());
        let key =
            DecodingKey::from_ec_components(key["x"].as_str().unwrap(), key["y"].as_str().unwrap())
                .unwrap();
        let mut rules = Validation::new(Algorithm::ES256);
        rules.set_audience(&[app["app_id"].as_str().unwrap()]);
        rules.set_issuer(&["authforge"]);
        decode::<Value>(token, &key, &rules).unwrap().claims
    };
    let claims = check(token).await;
    assert_eq!(
        (&claims["sub"], &claims["email_verified"]),
        (&ada["user"]["id"], &json!(false))
    );

    // After a rotation new tokens use the new key, and old ones still work.
    let kid = api
        .post("/v1/signing-keys/rotate")
        .admin()
        .send()
        .await
        .expect(200)["kid"]
        .clone();
    let newer = api
        .login(&app, "ada@example.com", PASSWORD)
        .await
        .expect(200);
    let newer = newer["access_token"].as_str().unwrap();
    assert_eq!(decode_header(newer).unwrap().kid.as_deref(), kid.as_str());
    check(newer).await;
    check(token).await;
    api.me(&json!(token)).await.expect(200);

    // Another instance picks the same keys up; one with another secret starts afresh.
    let twin = Api::new(db.clone()).await;
    twin.me(&json!(newer)).await.expect(200);
    let mut changed = config(EmailConfig::Off);
    changed.jwt_secret = SECRET.to_uppercase();
    let changed = Api::with(db.clone(), changed, Mailbox::default()).await;
    changed
        .me(&json!(newer))
        .await
        .refused(401, "token_expired");
    changed.refresh(&app, &ada).await.expect(200);
    let stored: Vec<u8> = sqlx::query_scalar("SELECT private_key FROM signing_keys")
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(
        !stored
            .windows(9)
            .any(|w| w == b"\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"),
        "stored unencrypted"
    );
}

#[sqlx::test]
async fn forged_and_expired_tokens_are_refused(db: PgPool) {
    use jsonwebtoken::{encode, EncodingKey, Header};
    let api = Api::new(db.clone()).await;
    let app = api.app("Todo").await;
    let ada = api.signup(&app, "ada@example.com").await;
    let token = ada["access_token"].as_str().unwrap();
    let (head, rest) = token.split_once('.').unwrap();
    let none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0";
    let claims = json!({ "sub": ada["user"]["id"], "aud": app["app_id"], "iss": "authforge", "iat": 1, "exp": 4102444800i64 });
    let hs = |secret: &str, kid: Option<&String>| {
        let header = Header {
            kid: kid.cloned(),
            ..Header::default()
        };
        encode(
            &header,
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    };
    let (kid, public): (String, String) = sqlx::query_as("SELECT kid, public_x FROM signing_keys")
        .fetch_one(&db)
        .await
        .unwrap();

    let mut tampered = token.to_string();
    let middle = head.len() + 20;
    let flipped = if &token[middle..=middle] == "A" {
        "B"
    } else {
        "A"
    };
    tampered.replace_range(middle..=middle, flipped);
    let unsigned = format!("{none}.{}.", rest.split_once('.').unwrap().0);
    let refused = async |token: &str, code: &str| {
        let call = api
            .get("/v1/auth/me")
            .header("authorization", format!("Bearer {token}"));
        call.send().await.refused(401, code);
    };
    for bad in ["", "x", "a.b.c", &tampered, &unsigned] {
        refused(bad, "unauthorized").await;
    }
    // Refused as well, but in the way that makes a client of version 0.1 refresh.
    for old in [hs("guess", None), hs(&public, None), hs(SECRET, None)] {
        refused(&old, "token_expired").await;
    }
    // The public key passed off as a shared secret, naming the right key id.
    refused(&hs(&public, Some(&kid)), "unauthorized").await;

    let mut short = config(EmailConfig::Off);
    short.access_token_ttl_secs = -60;
    let expired = Api::with(db, short, Mailbox::default())
        .await
        .login(&app, "ada@example.com", PASSWORD)
        .await;
    api.me(&expired.expect(200))
        .await
        .refused(401, "token_expired");
}

// ---- Email ----

#[sqlx::test]
async fn addresses_are_verified_by_button_not_by_link(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo & Co").await;
    let ada = api.signup(&app, "ada@example.com").await;
    let email = api.mail.next("Confirm").await;
    assert_eq!(
        (&email["to"], &email["from"]),
        (&json!("ada@example.com"), &json!("no-reply@example.com"))
    );
    assert!(email["html"].as_str().unwrap().contains("Todo &amp; Co"));
    let link = email["text"]
        .as_str()
        .unwrap()
        .split_whitespace()
        .find(|w| w.contains("token="))
        .unwrap()
        .to_string();
    let path = link.strip_prefix("https://auth.example.com").unwrap();
    let token = path.split_once('=').unwrap().1;

    // Mail scanners open links. That must not confirm anything.
    for _ in 0..2 {
        let page = api.get(path).send().await;
        assert_eq!(page.status, 200);
        assert!(page.text.contains(token));
        let policy = page.headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(policy.contains("default-src 'none'") && policy.contains("frame-ancestors 'none'"));
        assert_eq!(page.headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(page.headers[header::CACHE_CONTROL], "no-store");
    }
    assert_eq!(api.me(&ada).await.expect(200)["email_verified"], false);

    let form = format!("token={token}");
    let submit = || {
        api.post("/verify-email")
            .raw("application/x-www-form-urlencoded", &form)
            .send()
    };
    assert!(submit().await.text.contains("Email confirmed"));
    assert_eq!(api.me(&ada).await.expect(200)["email_verified"], true);
    assert_eq!(submit().await.status, 401);
    api.post("/v1/auth/resend-verification")
        .user(&ada)
        .send()
        .await
        .refused(409, "conflict");
}

#[sqlx::test]
async fn verification_can_be_sent_again(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    let ada = api.signup(&app, "ada@example.com").await;
    let first = api.mail.token("Confirm").await;
    api.post("/v1/auth/resend-verification")
        .user(&ada)
        .send()
        .await
        .expect(200);
    let second = api.mail.token("Confirm").await;
    assert_ne!(first, second);
    let verify = |token: &str| {
        api.post("/v1/auth/verify-email")
            .json(json!({ "token": token }))
            .send()
    };
    verify(&second).await.expect(200);
    verify(&second).await.refused(401, "unauthorized");
    verify("nonsense").await.refused(401, "unauthorized");
}

#[sqlx::test]
async fn a_forgotten_password_can_be_reset_once(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    let ada = api.signup(&app, "ada@example.com").await;
    let known = api.forgot(&app, "ada@example.com").await.expect(200);
    let unknown = api.forgot(&app, "nobody@example.com").await.expect(200);
    assert_eq!(known, unknown);
    let spare = api.mail.token("Reset").await;
    api.forgot(&app, "ada@example.com").await.expect(200);
    let token = api.mail.token("Reset").await;

    let reset = |token: String, password: &str| {
        let body = json!({ "token": token, "new_password": password });
        api.post("/v1/auth/reset-password").json(body).send()
    };
    // A refused password doesn't use the link up.
    reset(token.clone(), "password")
        .await
        .refused(422, "validation_error");
    let replies = join_all((0..5).map(|_| reset(token.clone(), NEW_PASSWORD))).await;
    assert_eq!(replies.iter().filter(|r| r.status == 200).count(), 1);
    reset(spare, NEW_PASSWORD)
        .await
        .refused(401, "unauthorized");

    api.me(&ada).await.refused(401, "unauthorized");
    api.refresh(&app, &ada).await.refused(401, "unauthorized");
    api.login(&app, "ada@example.com", PASSWORD)
        .await
        .refused(401, "invalid_credentials");
    let back = api
        .login(&app, "ada@example.com", NEW_PASSWORD)
        .await
        .expect(200);
    assert_eq!(back["user"]["email_verified"], true);
    assert_eq!(api.mail.next("was changed").await["to"], "ada@example.com");
}

#[sqlx::test]
async fn the_reset_page_works_without_scripts(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    api.signup(&app, "ada@example.com").await;
    api.forgot(&app, "ada@example.com").await.expect(200);
    let token = api.mail.token("Reset").await;

    // Where the links of version 0.1 pointed.
    let moved = api
        .get(&format!("/v1/auth/reset-password?token={token}"))
        .send()
        .await;
    let target = format!("https://auth.example.com/reset-password?token={token}");
    assert_eq!(
        (
            moved.status.as_u16(),
            moved.headers[header::LOCATION].to_str().unwrap()
        ),
        (303, target.as_str())
    );
    assert_eq!(
        api.get("/v1/auth/verify-email?token=%0d%0aSet-Cookie:a")
            .send()
            .await
            .status,
        401
    );

    let page = api
        .get(&format!("/reset-password?token={token}"))
        .send()
        .await;
    assert!(
        page.status == 200 && page.text.contains("new_password") && !page.text.contains("<script")
    );
    let submit = |password: &str| {
        let form = format!("token={token}&new_password={}", password.replace(' ', "+"));
        api.post("/reset-password")
            .raw("application/x-www-form-urlencoded", &form)
            .send()
    };
    let retry = submit("password").await;
    assert!(
        retry.status == 422
            && retry.text.contains("too easy to guess")
            && retry.text.contains(&token)
    );
    assert!(submit(NEW_PASSWORD).await.text.contains("Password changed"));
    api.login(&app, "ada@example.com", NEW_PASSWORD)
        .await
        .expect(200);

    let used = api
        .get(&format!("/reset-password?token={token}"))
        .send()
        .await;
    assert!(used.status == 401 && used.text.contains("doesn't work"));
    let hostile = api
        .get("/verify-email?token=%22%3E%3Cscript%3E")
        .send()
        .await;
    assert!(!hostile.text.contains("<script"));
}

#[sqlx::test]
async fn links_can_lead_to_the_apps_own_pages(db: PgPool) {
    let api = Api::new(db).await;
    let body = json!({ "name": "Todo", "owner_email": "dev@example.com",
        "verify_url": "https://todo.example.com/verify?lang=en", "reset_url": "https://todo.example.com/reset" });
    let app = api
        .post("/v1/apps")
        .admin()
        .json(body)
        .send()
        .await
        .expect(201);
    api.signup(&app, "ada@example.com").await;
    let text = |email: Value| email["text"].as_str().unwrap().to_string();
    assert!(text(api.mail.next("Confirm").await)
        .contains("https://todo.example.com/verify?lang=en&token="));
    api.forgot(&app, "ada@example.com").await.expect(200);
    assert!(text(api.mail.next("Reset").await).contains("https://todo.example.com/reset?token="));
}

#[sqlx::test]
async fn reset_emails_are_limited_and_retried(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    api.signup(&app, "ada@example.com").await;
    api.mail.next("Confirm").await;
    api.mail.ids.lock().unwrap().clear();
    *api.mail.failures.lock().unwrap() = 1;
    for email in ["ada@example.com", "nobody@example.com"] {
        for _ in 0..5 {
            api.forgot(&app, email).await.expect(200);
        }
        api.forgot(&app, email).await.refused(429, "rate_limited");
    }
    for _ in 0..5 {
        api.mail.next("Reset").await;
    }
    // Six deliveries for five emails: the failed one came again with the same id.
    let mut ids = api.mail.ids.lock().unwrap().clone();
    assert_eq!(ids.len(), 6);
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 5);
}

// ---- Accounts ----

#[sqlx::test]
async fn changing_the_password_needs_the_current_one(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    let ada = api.signup(&app, "ada@example.com").await;
    let phone = api
        .login(&app, "ada@example.com", PASSWORD)
        .await
        .expect(200);
    api.forgot(&app, "ada@example.com").await.expect(200);
    let link = api.mail.token("Reset").await;
    let change = |current: &str, new: &str| {
        let body = json!({ "current_password": current, "new_password": new });
        api.post("/v1/auth/change-password")
            .user(&ada)
            .json(body)
            .send()
    };
    change("wrong", NEW_PASSWORD)
        .await
        .refused(401, "invalid_credentials");
    change(PASSWORD, "ada@example.com")
        .await
        .refused(422, "validation_error");
    change(PASSWORD, NEW_PASSWORD).await.expect(200);

    api.me(&ada).await.expect(200);
    api.me(&phone).await.refused(401, "unauthorized");
    let body = json!({ "token": link, "new_password": "yet another password" });
    api.post("/v1/auth/reset-password")
        .json(body)
        .send()
        .await
        .refused(401, "unauthorized");
    api.login(&app, "ada@example.com", NEW_PASSWORD)
        .await
        .expect(200);
    for _ in 0..10 {
        change("wrong", NEW_PASSWORD)
            .await
            .refused(401, "invalid_credentials");
    }
    change(NEW_PASSWORD, PASSWORD)
        .await
        .refused(429, "rate_limited");
}

#[sqlx::test]
async fn a_deleted_account_is_gone(db: PgPool) {
    let api = Api::new(db.clone()).await;
    let app = api.app("Todo").await;
    let ada = api.signup(&app, "ada@example.com").await;
    let delete = |password: &str| {
        api.call(Method::DELETE, "/v1/auth/me")
            .user(&ada)
            .json(json!({ "password": password }))
            .send()
    };
    delete("wrong").await.refused(401, "invalid_credentials");
    delete(PASSWORD).await.expect(204);
    api.me(&ada).await.refused(401, "unauthorized");
    api.refresh(&app, &ada).await.refused(401, "unauthorized");
    api.state.tasks.close();
    api.state.tasks.wait().await;
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM users) + (SELECT count(*) FROM sessions)
              + (SELECT count(*) FROM refresh_tokens) + (SELECT count(*) FROM verification_tokens)",
    )
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(left, 0);
    api.signup(&app, "ada@example.com").await;
}

#[sqlx::test]
async fn apps_manage_only_their_own_users(db: PgPool) {
    let api = Api::new(db).await;
    let (app, other) = (api.app("Todo").await, api.app("Notes").await);
    let mut sessions = Vec::new();
    for name in ["ada", "bob", "cy"] {
        sessions.push(api.signup(&app, &format!("{name}@example.com")).await);
    }
    let first = api
        .get("/v1/users?limit=2")
        .app(&app)
        .send()
        .await
        .expect(200);
    let rest = api
        .get(&format!(
            "/v1/users?limit=2&after={}",
            first["next"].as_str().unwrap()
        ))
        .app(&app);
    let rest = rest.send().await.expect(200);
    assert_eq!(
        (
            first["users"].as_array().unwrap().len(),
            rest["users"].as_array().unwrap().len()
        ),
        (2, 1)
    );
    assert_eq!(rest["next"], Value::Null);
    let found = api
        .get("/v1/users?email=BOB@example.com")
        .app(&app)
        .send()
        .await
        .expect(200);
    assert_eq!(found["users"][0]["id"], sessions[1]["user"]["id"]);
    assert_eq!(
        api.get("/v1/users").app(&other).send().await.expect(200)["users"],
        json!([])
    );
    api.get("/v1/users?limit=9999")
        .app(&app)
        .send()
        .await
        .refused(422, "validation_error");

    let path = format!("/v1/users/{}", sessions[0]["user"]["id"].as_str().unwrap());
    let disable = |app: &Value, disabled: bool| {
        api.call(Method::PATCH, &path)
            .app(app)
            .json(json!({ "disabled": disabled }))
            .send()
    };
    api.get(&path)
        .app(&other)
        .send()
        .await
        .refused(404, "not_found");
    disable(&other, true).await.refused(404, "not_found");
    api.call(Method::DELETE, &path)
        .app(&other)
        .send()
        .await
        .refused(404, "not_found");

    assert_eq!(disable(&app, true).await.expect(200)["disabled"], true);
    api.me(&sessions[0]).await.refused(401, "unauthorized");
    api.refresh(&app, &sessions[0])
        .await
        .refused(403, "account_disabled");
    api.login(&app, "ada@example.com", "wrong")
        .await
        .refused(401, "invalid_credentials");
    api.login(&app, "ada@example.com", PASSWORD)
        .await
        .refused(403, "account_disabled");
    disable(&app, false).await.expect(200);
    api.login(&app, "ada@example.com", PASSWORD)
        .await
        .expect(200);
    api.call(Method::DELETE, &path)
        .app(&app)
        .send()
        .await
        .expect(204);
    api.get(&path)
        .app(&app)
        .send()
        .await
        .refused(404, "not_found");
}

// ---- The service ----

#[sqlx::test]
async fn mistakes_get_errors_in_one_format(db: PgPool) {
    let api = Api::new(db).await;
    let app = api.app("Todo").await;
    let login =
        |kind: &str, body: &str| api.post("/v1/auth/login").app(&app).raw(kind, body).send();
    login("application/json", "{")
        .await
        .refused(400, "bad_request");
    login("application/json", "{}")
        .await
        .refused(422, "validation_error");
    login("text/plain", "{}")
        .await
        .refused(415, "unsupported_media_type");
    let huge = json!({ "email": "ada@example.com", "password": "x".repeat(40_000) }).to_string();
    login("application/json", &huge)
        .await
        .refused(413, "payload_too_large");
    api.get("/nothing").send().await.refused(404, "not_found");
    api.get("/v1/auth/login")
        .send()
        .await
        .refused(405, "method_not_allowed");
    api.get("/v1/users/not-a-uuid")
        .app(&app)
        .send()
        .await
        .refused(400, "bad_request");
    api.get("/v1/users")
        .send()
        .await
        .refused(401, "unauthorized");
    api.get("/v1/users")
        .header("x-app-id", "nope")
        .header("x-app-secret", "x")
        .send()
        .await
        .refused(401, "unauthorized");
}

#[sqlx::test]
async fn probes_and_headers(db: PgPool) {
    let api = Api::new(db.clone()).await;
    let reply = api
        .get("/ready")
        .header("x-request-id", "abc-123")
        .send()
        .await;
    assert_eq!((reply.status.as_u16(), reply.text.as_str()), (200, "ok"));
    assert_eq!(reply.headers["x-request-id"], "abc-123");
    assert_eq!(reply.headers["x-content-type-options"], "nosniff");
    assert_eq!(
        reply.headers["strict-transport-security"],
        "max-age=31536000"
    );
    let reply = api
        .get("/health")
        .header("x-request-id", "<b>")
        .send()
        .await;
    assert_ne!(reply.headers["x-request-id"], "<b>");
    let reply = api.get("/.well-known/jwks.json").send().await;
    assert_eq!(reply.headers[header::CACHE_CONTROL], "public, max-age=300");

    // Without its database the service is alive but not ready, and says so.
    let app = api.app("Todo").await;
    db.close().await;
    api.get("/health")
        .send()
        .await
        .text
        .eq("ok")
        .then_some(())
        .unwrap();
    api.get("/ready").send().await.refused(503, "unavailable");
    let reply = api.login(&app, "ada@example.com", PASSWORD).await;
    assert!(reply.headers.contains_key(header::RETRY_AFTER));
    reply.refused(503, "unavailable");
}

#[sqlx::test]
async fn a_running_server_survives_new_columns(db: PgPool) {
    let api = Api::new(db.clone()).await;
    let app = api.app("Todo").await;
    let first = api.signup(&app, "ada@example.com").await;
    let everything = async |email: &str| {
        api.signup(&app, email).await;
        let session = api.login(&app, email, PASSWORD).await.expect(200);
        let session = api.refresh(&app, &session).await.expect(200);
        api.me(&session).await.expect(200);
        api.get("/v1/auth/sessions")
            .user(&session)
            .send()
            .await
            .expect(200);
        api.post("/v1/auth/resend-verification")
            .user(&session)
            .send()
            .await
            .expect(200);
        api.get("/v1/users").app(&app).send().await.expect(200);
        api.get("/v1/apps").admin().send().await.expect(200);
        let path = format!("/v1/users/{}", first["user"]["id"].as_str().unwrap());
        api.get(&path).app(&app).send().await.expect(200);
        let enable = json!({ "disabled": false });
        api.call(Method::PATCH, &path)
            .app(&app)
            .json(enable)
            .send()
            .await
            .expect(200);
        let path = format!("/v1/apps/{}", app["app_id"].as_str().unwrap());
        api.call(Method::PATCH, &path)
            .admin()
            .json(json!({}))
            .send()
            .await
            .expect(200);
        api.app("Another").await;
    };
    // Enough rounds for every pooled connection to have prepared its queries.
    for i in 0..5 {
        everything(&format!("before{i}@example.com")).await;
    }
    for table in [
        "apps",
        "users",
        "sessions",
        "refresh_tokens",
        "verification_tokens",
    ] {
        let sql = format!("ALTER TABLE {table} ADD COLUMN later TEXT");
        sqlx::raw_sql(&sql).execute(&db).await.unwrap();
    }
    for i in 0..5 {
        everything(&format!("after{i}@example.com")).await;
    }
}

#[sqlx::test(migrations = false)]
async fn sessions_from_version_0_1_carry_on(db: PgPool) {
    sqlx::raw_sql(include_str!("../migrations/001_init.sql"))
        .execute(&db)
        .await
        .unwrap();
    let hash = authforge::crypto::hash_token;
    let app =
        json!({ "app_id": "11111111-1111-4111-8111-111111111111", "app_secret": "old-secret" });
    let password = authforge::crypto::Passwords::new(8)
        .unwrap()
        .hash_new(PASSWORD.into(), vec![])
        .await
        .unwrap();
    let old_version = |sql: &'static str| sqlx::query(sql).bind(app["app_id"].as_str().unwrap());
    old_version("INSERT INTO apps (id, name, secret_hash, owner_email) VALUES ($1::uuid, 'Old', $2, 'a@b.co')")
        .bind(hash("old-secret")).execute(&db).await.unwrap();
    old_version(
        "INSERT INTO users (app_id, email, password_hash) VALUES ($1::uuid, 'ada@example.com', $2)",
    )
    .bind(&password)
    .execute(&db)
    .await
    .unwrap();

    let migration = include_str!("../migrations/002_sessions_keys_limits.sql");
    sqlx::raw_sql(migration).execute(&db).await.unwrap();
    // Issued by 0.1, one of them even after the schema changed.
    for (token, used) in [("one", false), ("two", false), ("spent", true)] {
        old_version(
            "INSERT INTO refresh_tokens (user_id, app_id, token_hash, expires_at, revoked_at)
             SELECT id, app_id, $2, now() + interval '1 day', CASE WHEN $3 THEN now() END FROM users WHERE app_id = $1::uuid",
        ).bind(hash(token)).bind(used).execute(&db).await.unwrap();
    }
    let api = Api::new(db).await;
    let old = |token: &str| json!({ "refresh_token": token });
    let one = join_all((0..4).map(|_| async { api.refresh(&app, &old("one")).await })).await;
    assert_eq!(one.iter().filter(|r| r.status == 200).count(), 1);
    let two = api.refresh(&app, &old("two")).await.expect(200);
    api.me(&two).await.expect(200);
    api.login(&app, "ada@example.com", PASSWORD)
        .await
        .expect(200);
    // As before, using a spent one signs the user out everywhere.
    api.refresh(&app, &old("spent"))
        .await
        .refused(401, "unauthorized");
    api.me(&two).await.refused(401, "unauthorized");
}
