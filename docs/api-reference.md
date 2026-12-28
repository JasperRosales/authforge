# API reference

Requests and responses are JSON, at most 32 KB per request. Times are RFC 3339, except
those ending in `_expires_at`, which are Unix seconds.

## Credentials

| Name      | Headers |
|-----------|---------|
| **admin** | `X-Admin-Key` |
| **app**   | `X-App-Id` and `X-App-Secret` |
| **user**  | `Authorization: Bearer <access_token>`, and `X-App-Id` to have the token checked against your app |

Requests with app credentials may add `X-End-User-IP` and `X-End-User-Agent`; see the
[integration guide](integration-guide.md#4-tell-authforge-who-is-asking).

## Errors

```json
{ "error": { "code": "invalid_credentials", "message": "Invalid email or password." } }
```

Rely on `code`; the wording of `message` may change.

| Status | Code | Meaning |
|--------|------|---------|
| 400 | `bad_request` | Not valid JSON, or a malformed address |
| 401 | `invalid_credentials` | Wrong email or password |
| 401 | `unauthorized` | Missing or wrong credentials, or a session, link or token that is no longer valid |
| 401 | `token_expired` | Refresh, then try again |
| 403 | `account_disabled` | The app has disabled this user |
| 403 | `forbidden` | Managing apps is switched off on this server |
| 404 | `not_found` | |
| 405 | `method_not_allowed` | |
| 409 | `conflict` | The address is taken, or already verified |
| 413 | `payload_too_large` | |
| 415 | `unsupported_media_type` | `Content-Type: application/json` is missing |
| 422 | `validation_error` | A value is missing or not acceptable; the message says which |
| 429 | `rate_limited` | Wait for `Retry-After` seconds |
| 500 | `internal_error` | |
| 503 | `unavailable` | Overloaded, or the database is away. Try again after `Retry-After` seconds |

Every response has an `X-Request-Id`, which is also in the log. Send your own (letters,
digits and dashes, up to 64) to follow a request through your systems.

## Limits

| What | Limit |
|------|-------|
| Failed logins for one address in one app | 10 in 15 minutes |
| Logins from one `X-End-User-IP` | 100 in 15 minutes |
| Signups from one `X-End-User-IP` | 20 an hour |
| Reset emails to one address | 5 an hour |
| Verification emails asked for by one user | 5 an hour |
| Wrong current passwords by a signed-in user | 10 in 15 minutes |

## Signing in

These need **app** credentials.

### `POST /v1/auth/signup`

`{ "email", "password" }` → `201`

```json
{
  "user": {
    "id": "0b0e…", "app_id": "6d2f…", "email": "ana@example.com",
    "email_verified": false, "disabled": false, "created_at": "2026-12-28T09:30:00.123456Z"
  },
  "access_token": "<JWT>",
  "access_token_expires_at": 1798451100,
  "refresh_token": "<random>",
  "refresh_token_expires_at": 1801042200,
  "token_type": "Bearer"
}
```

Passwords have 8 to 128 characters and must not be easy to guess. A link to verify the
address is sent by email. The user is signed in without waiting for that.

### `POST /v1/auth/login`

`{ "email", "password" }` → `200`, same as signup.

### `POST /v1/auth/refresh`

`{ "refresh_token" }` → `200`, same as signup, with **new** tokens. The old refresh token is
used up; presenting it again ends the session.

### `POST /v1/auth/logout`

`{ "refresh_token" }` → `200` `{ "logged_out": true }`. Ends the session, access tokens
included. The answer is the same if the token was no longer valid.

### `POST /v1/auth/forgot-password`

`{ "email" }` → `200`, whether or not the account exists. If it does, a link that works once
within an hour is sent.

## Links from emails

No credentials: the token from the link is the credential.

### `POST /v1/auth/verify-email`

`{ "token" }` → `200` `{ "verified": true }`

### `POST /v1/auth/reset-password`

`{ "token", "new_password" }` → `200` `{ "reset": true }`. Signs the user out everywhere,
makes earlier reset links useless, and confirms the address. A password that isn't accepted
(`422`) doesn't use up the link.

`GET /verify-email` and `GET /reset-password` are the pages that emails link to by default.

## The user's own account

These need a **user** token.

### `GET /v1/auth/me`

→ `200`, the user as in signup.

### `DELETE /v1/auth/me`

`{ "password" }` → `204`. Deletes the account and everything stored about it.

### `POST /v1/auth/change-password`

`{ "current_password", "new_password" }` → `200` `{ "changed": true }`. Signs out all other
devices and tells the user by email.

### `POST /v1/auth/resend-verification`

→ `200`. Sends a new link. `409` if the address is already verified.

### `GET /v1/auth/sessions`

→ `200`

```json
{ "sessions": [ {
  "id": "9f1c…", "ip": "203.0.113.9", "user_agent": "Mozilla/5.0 …",
  "created_at": "…", "last_used_at": "…", "current": true
} ] }
```

### `DELETE /v1/auth/sessions/{id}`

→ `204`. Signs that device out.

### `POST /v1/auth/logout-all`

→ `200` `{ "logged_out": true }`. Signs out every device, including this one.

## An app's users

These need **app** credentials and only see the users of that app.

### `GET /v1/users`

Query: `email` for an exact address, `limit` (1–200, default 50), `after`.

→ `200` `{ "users": [ … ], "next": "<id>" }`. To get the next page, pass `next` as `after`.
It is `null` on the last page.

### `GET /v1/users/{id}`

→ `200`, one user.

### `PATCH /v1/users/{id}`

`{ "disabled": true }` → `200`, the user. A disabled user is signed out everywhere and can't
sign in until `disabled` is `false` again.

### `DELETE /v1/users/{id}`

→ `204`. Deletes the account and everything stored about it.

## Apps

These need the **admin** key, except where noted.

### `POST /v1/apps`

`{ "name", "owner_email", "verify_url"?, "reset_url"? }` → `201`

```json
{ "app_id": "6d2f…", "name": "Todo App", "app_secret": "af_live_…" }
```

The secret is only shown here. The two addresses are for
[pages of your own](integration-guide.md#6-emails); they need HTTPS, except on `localhost`.

### `GET /v1/apps`

→ `200` `{ "apps": [ { "app_id", "name", "owner_email", "verify_url", "reset_url", "created_at" } ] }`

### `PATCH /v1/apps/{id}`

Any of `name`, `owner_email`, `verify_url`, `reset_url` → `200`, the app. `null` removes an
address.

### `DELETE /v1/apps/{id}`

→ `204`. The app's credentials and all its users' tokens stop working at once. The data
stays in the database.

### `POST /v1/apps/rotate-secret` (app credentials)

`{ "grace_minutes"? }` → `200`, same as registering, with a new secret. The old one stops
working at once, or after `grace_minutes` (up to a week). Use that to replace the secret on
your servers without an interruption. The body may be left out.

### `POST /v1/apps/{id}/rotate-secret`

The same, for an app that lost its secret.

### `POST /v1/signing-keys/rotate`

→ `200` `{ "kid" }`. New tokens are signed with a new key. Existing ones stay valid until
they expire.

## The service

| Endpoint | Answer |
|----------|--------|
| `GET /.well-known/jwks.json` | The public keys, as a [JWK set](https://www.rfc-editor.org/rfc/rfc7517) |
| `GET /health` | `ok` while the process runs. Doesn't touch the database |
| `GET /ready` | `ok` if the database answers, otherwise `503` |
