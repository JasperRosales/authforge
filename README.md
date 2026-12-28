# AuthForge

Accounts and sign-in for your applications, as one small **Rust** service on top of
**PostgreSQL**. Each app you register gets its own users, with signup, login, sessions,
email verification and password reset.

| Doc                                            | Contents                                       |
|------------------------------------------------|------------------------------------------------|
| [Getting started](docs/getting-started.md)     | Run it locally and register your first app     |
| [Integration guide](docs/integration-guide.md) | Connect your app, with code                    |
| [API reference](docs/api-reference.md)         | Every endpoint, body and error code            |
| [Configuration](docs/configuration.md)         | Every setting, and a checklist for production  |
| [Security](docs/security.md)                   | What it protects against, and what it doesn't  |
| [Architecture](docs/architecture.md)           | How the code is organised, and why             |
| [Upgrading](docs/upgrading.md)                 | From 0.1 to 0.2                                |

## What you get

- **Separate users per app.** The same address can have an account in two apps, and a
  token from one is refused by the other.
- **Access tokens your app can check by itself.** ES256 JWTs with published keys
  (`/.well-known/jwks.json`). Holding the public key lets you check tokens, not make them.
- **Refresh tokens that work once.** Using a copied one ends the session, even when both
  copies arrive at the same moment.
- **Signing out that works at once**, for one device or all of them.
- **Real emails** over SMTP or [Resend](https://resend.com), with ready-made pages for the
  links, or your own.
- **Limits on guessing** passwords, shared by all instances.
- **User management** for your backend: find, disable and delete users.
- **Made for production:** structured logs with an audit trail, health and readiness
  checks, clean shutdown, automatic migrations.

## Quick start

You need Rust 1.85+ and a PostgreSQL 14+ database.

```sh
cp .env.example .env    # set DATABASE_URL, JWT_SECRET and ADMIN_API_KEY
cargo run --release
```

Register an app. The secret is shown this one time:

```sh
curl -X POST http://localhost:8080/v1/apps \
  -H "X-Admin-Key: $ADMIN_API_KEY" -H "Content-Type: application/json" \
  -d '{"name": "Todo App", "owner_email": "dev@example.com"}'
# {"app_id":"…","name":"Todo App","app_secret":"af_live_…"}
```

Sign a user up, from your app's server:

```sh
curl -X POST http://localhost:8080/v1/auth/signup \
  -H "X-App-Id: $APP_ID" -H "X-App-Secret: $APP_SECRET" -H "Content-Type: application/json" \
  -d '{"email": "ana@example.com", "password": "tall ships sail west"}'
```

The [integration guide](docs/integration-guide.md) continues from here.

## Endpoints

| Method and path                                 | Credentials | Purpose                                     |
|-------------------------------------------------|-------------|---------------------------------------------|
| `POST` `GET` `/v1/apps`                         | admin       | Register an app, list apps                  |
| `PATCH` `DELETE` `/v1/apps/{id}`                | admin       | Change or delete an app                     |
| `POST /v1/apps/{id}/rotate-secret`              | admin       | New secret for an app that lost its own     |
| `POST /v1/apps/rotate-secret`                   | app         | An app renews its own secret                |
| `POST /v1/signing-keys/rotate`                  | admin       | Sign tokens with a new key                  |
| `POST /v1/auth/signup` `login` `refresh` `logout` | app       | The life of a session                       |
| `POST /v1/auth/forgot-password`                 | app         | Email a reset link                          |
| `POST /v1/auth/verify-email` `reset-password`   | link token  | For pages of your own                       |
| `GET` `DELETE` `/v1/auth/me`                    | user        | Read or delete the own account              |
| `POST /v1/auth/change-password` `resend-verification` `logout-all` | user | The own account          |
| `GET /v1/auth/sessions`, `DELETE …/{id}`        | user        | Signed-in devices                           |
| `GET /v1/users`, `GET` `PATCH` `DELETE` `…/{id}` | app        | An app's users                              |
| `GET /.well-known/jwks.json`                    | –           | Public keys                                 |
| `GET /health`, `GET /ready`                     | –           | Alive; able to reach the database           |

Credentials: **admin** is `X-Admin-Key`, **app** is `X-App-Id` with `X-App-Secret`, **user**
is `Authorization: Bearer <access token>`.

## Not included

Sign-in with Google and the like, two-factor authentication, and changing an email address.
AuthForge is not an OAuth or OpenID provider: apps talk to it through the API above.

## Development

```sh
# Each test creates its own database on this server
DATABASE_URL=postgres://postgres@localhost/postgres cargo test
cargo clippy --all-targets -- -D warnings
cargo audit
```

## License

MIT — see [LICENSE](LICENSE).
