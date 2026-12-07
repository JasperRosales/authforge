# API Reference

Base URL: `http://localhost:8080` (adjust for your deployment).

All request and response bodies are JSON. Errors are returned as:

```json
{ "error": { "code": "invalid_credentials", "message": "Invalid email or password." } }
```

Common error codes: `validation_error` (422), `invalid_credentials` (401),
`unauthorized` (401), `token_expired` (401), `conflict` (409), `not_found`
(404), `internal_error` (500).

## Authentication model

Two independent credentials are involved:

1. **App credentials** — `X-App-Id` and `X-App-Secret` headers identify *your
   application*. They scope every operation to that app's isolated user pool.
2. **User tokens** — `Authorization: Bearer <access_token>` identifies a
   *signed-in user*. Access tokens are JWTs (HS256, default 15 min). When one
   expires you get `401 {"error":{"code":"token_expired"}}`; exchange the
   refresh token for a new pair via `/v1/auth/refresh`.

## Health

### `GET /health`

Returns `ok`. Use as a liveness/readiness probe.

## App management

### `POST /v1/apps` — register an application

> ⚠️ Open bootstrap endpoint. Protect it in production.

```
POST /v1/apps
{ "name": "Todo App", "owner_email": "dev@example.com" }
```

`201 Created`:

```json
{ "app_id": "0d7b…", "app_secret": "af_live_…", "name": "Todo App" }
```

The secret is returned **exactly once**; only its SHA-256 hash is stored.

### `POST /v1/apps/rotate-secret` — rotate an app secret

Headers: `X-App-Id`, `X-App-Secret`. Returns a new secret (the old one is
invalidated immediately). `200 OK`, same shape as above.

## Authentication lifecycle

All endpoints below require app headers unless noted.

### `POST /v1/auth/signup`

```
{ "email": "user@example.com", "password": "correct horse battery staple" }
```

`201 Created` — same token payload as [login](#post-v1authlogin). The account
starts with `email_verified: false`.

### `POST /v1/auth/login`

```
{ "email": "user@example.com", "password": "…" }
```

`200 OK`:

```json
{
  "user": {
    "id": "…",
    "email": "user@example.com",
    "email_verified": false,
    "created_at": "2026-12-07T12:00:00Z"
  },
  "access_token": "<JWT>",
  "access_token_expires_at": 1796646350,
  "refresh_token": "<opaque>",
  "token_type": "Bearer"
}
```

### `POST /v1/auth/refresh`

```
{ "refresh_token": "<opaque>" }
```

`200 OK` — same payload as login with a **new** refresh token. Refresh tokens
are single-use; the old one is revoked. Reusing a revoked token revokes the
user's **entire token family** (reuse detection).

### `POST /v1/auth/logout`

```
{ "refresh_token": "<opaque>" }
```

Revokes that one refresh token. `200 OK` → `{"logged_out": true}`.

### `POST /v1/auth/logout-all`

Headers: app headers **+ `Authorization: Bearer <access_token>`**.

Revokes every session for the user. `200 OK` → `{"logged_out": true}`.

## Account

### `GET /v1/auth/me`

Headers: `Authorization: Bearer <access_token>` (app headers not required).

`200 OK` — the authenticated user record.

### `GET /v1/auth/verify-email`

No auth. Called by the user's browser from the verification link:

```
GET /v1/auth/verify-email?token=<verification token>
```

Marks the account verified. `200 OK`.

> Links are logged, not emailed, in v1 — see README limitations.

### `POST /v1/auth/forgot-password`

Headers: app headers.

```
{ "email": "user@example.com" }
```

Always returns `200 OK` (no user enumeration), even for unknown emails. Sends
a reset link when the user exists.

### `POST /v1/auth/reset-password`

No auth — the token in the body is the credential.

```
{ "token": "<reset token>", "new_password": "…" }
```

`200 OK`. Revokes **all** of the user's sessions ("logout everywhere").

## Related

- [Integration Guide](integration-guide.md) — client-side flows
- [Configuration](configuration.md)
