# AuthForge

Authentication-as-a-Service backend written in **Rust** (axum + sqlx +
PostgreSQL). Other applications register with AuthForge, receive an app
ID/secret, and get a complete email+password auth system: signup, login, JWT
access tokens, rotating refresh tokens, email verification, and password
reset.

## Table of Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Integrating an app](#integrating-an-app)
- [Endpoints](#endpoints)
- [Security](#security)
- [Current limitations (v1)](#current-limitations-v1)
- [Project layout](#project-layout)
- [Documentation](#documentation)
- [License](#license)

## Features

- **Multi-tenant by design** — each registered app gets an isolated user pool;
  tokens are audience-bound to the app (`aud` claim).
- **JWT access tokens** (HS256, 15 min default) + **rotating refresh tokens**
  (30 days, single-use) with **reuse detection** that revokes the whole token
  family.
- **Email verification** and **password reset** flows with hashed, single-use
  tokens; reset signs the user out everywhere.
- **Argon2id** password hashing, SHA-256-hashed refresh/app-secret storage,
  constant-time secret comparison.
- Zero-enumeration `forgot-password`, timing-flattened login.
- Auto-migrating: a fresh database self-initializes on startup.

## Quick start

```sh
# 1. Create a Postgres DB (e.g. a Neon project)
neonctl projects create --name authforge
# copy the pooled connection string into DATABASE_URL

# 2. Configure (migrations apply automatically on startup)
cp .env.example .env   # set DATABASE_URL and a long random JWT_SECRET

# 3. Run
cargo run
```

Full instructions: **[docs/getting-started.md](docs/getting-started.md)** ·
all env vars: **[docs/configuration.md](docs/configuration.md)**

## Integrating an app

**1. Register your app** (one-time; returns the secret exactly once — only its
SHA-256 hash is stored):

```
POST /v1/apps
{ "name": "Todo App", "owner_email": "dev@todo.example" }

201 → { "app_id": "...", "app_secret": "...", "name": "Todo App" }
```

**2. Call auth endpoints with your credentials in headers:**

```
X-App-Id: <app_id>
X-App-Secret: <app_secret>
```

Each app has its own isolated user pool — the same email can sign up under
different apps independently.

Client-side walkthrough: **[docs/integration-guide.md](docs/integration-guide.md)**

## Endpoints

| Method | Path                       | Auth headers | Body / Query                           |
|--------|----------------------------|--------------|----------------------------------------|
| POST   | `/v1/apps`                 | –            | `{name, owner_email}`                  |
| POST   | `/v1/apps/rotate-secret`   | app          | –                                      |
| POST   | `/v1/auth/signup`          | app          | `{email, password}`                    |
| POST   | `/v1/auth/login`           | app          | `{email, password}`                    |
| POST   | `/v1/auth/refresh`         | app          | `{refresh_token}`                      |
| POST   | `/v1/auth/logout`          | app          | `{refresh_token}`                      |
| POST   | `/v1/auth/logout-all`      | app + Bearer | –                                      |
| GET    | `/v1/auth/me`              | Bearer       | –                                      |
| GET    | `/v1/auth/verify-email`    | –            | `?token=...` (from verification link)  |
| POST   | `/v1/auth/forgot-password` | app          | `{email}`                              |
| POST   | `/v1/auth/reset-password`  | –            | `{token, new_password}`                |

`signup`/`login` return:

```json
{
  "user": { "id": "...", "email": "...", "email_verified": false, "created_at": "..." },
  "access_token": "<JWT, 15 min default>",
  "access_token_expires_at": 1796646350,
  "refresh_token": "<opaque, 30 days, single-use, rotated on refresh>",
  "token_type": "Bearer"
}
```

Consuming apps authenticate their own API requests with
`Authorization: Bearer <access_token>` and refresh when it expires (401 with
`code: "token_expired"`).

Full request/response details: **[docs/api-reference.md](docs/api-reference.md)**

## Security

- Passwords hashed with **Argon2id**.
- Refresh tokens and verification tokens are stored **hashed (SHA-256)**; the
  raw value exists only at issue time.
- Refresh tokens are **single-use with rotation**; reusing a revoked token
  revokes the user's entire token family (reuse detection).
- Password reset revokes all sessions ("logout everywhere").
- `forgot-password` always returns 200 (no user enumeration); login runs a
  dummy hash verification for unknown users to flatten timing.
- App secrets are compared in constant time.
- Access-token claims: `sub` (user id), `aud` (app id), `iss`, `exp`, `iat`,
  HS256-signed with `JWT_SECRET`. JWKS/RS256 is a natural next step.

Details & threat model: **[docs/security.md](docs/security.md)**

## Current limitations (v1)

- Verification/reset links are **logged**, not emailed — wire `deliver` in
  `routes/auth.rs` and `routes/account.rs` to SMTP or an email API.
- `POST /v1/apps` is open bootstrap; put it behind an admin credential in prod.
- No rate limiting yet (tower middleware slot is ready for it).

## Project layout

```
src/
  main.rs           startup, pool, migrations
  config.rs         env config
  router.rs         route table
  state.rs          shared AppState
  error.rs          AppError → JSON problem responses
  crypto.rs         Argon2id, token generation/hashing
  tokens.rs         JWT issue/verify
  extractors.rs     CurrentApp (app authn), AuthedUser (Bearer authn)
  routes/
    apps.rs         app registration & secret rotation
    auth.rs         signup/login/refresh
    account.rs      me, verify-email, forgot/reset password, logout
migrations/001_init.sql
```

Deeper dive: **[docs/architecture.md](docs/architecture.md)**

## Documentation

| Doc                                            | Contents                                    |
|------------------------------------------------|---------------------------------------------|
| [Getting started](docs/getting-started.md)     | Prerequisites, local setup, first run       |
| [Configuration](docs/configuration.md)         | Every environment variable + prod checklist |
| [API reference](docs/api-reference.md)         | All endpoints, payloads, error codes        |
| [Integration guide](docs/integration-guide.md) | Client-side flows, token refresh patterns   |
| [Security](docs/security.md)                   | Hashing, token design, tenancy, gaps        |
| [Architecture](docs/architecture.md)           | Module map, data model, invariants          |

## License

TBD — add a `LICENSE` before public release.
