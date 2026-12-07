# Integration Guide

How to add AuthForge authentication to a client application (web, mobile, or
another backend).

## Overview

```
Your app                                AuthForge
--------                                ---------
1. POST /v1/apps            ────────▶   returns app_id + app_secret (once)
2. user signs up / logs in  ────────▶   POST /v1/auth/login  (X-App-Id/X-App-Secret)
3. store tokens             ◀────────   access_token (JWT, 15 min) + refresh_token (30 d)
4. call your API with       ────────▶   your API validates the JWT or forwards the
   Authorization: Bearer …               Bearer token to AuthForge /v1/auth/me
5. on 401 token_expired     ────────▶   POST /v1/auth/refresh → new token pair
```

## 1. Register your app (one-time)

```
POST /v1/apps
{ "name": "Todo App", "owner_email": "dev@example.com" }
```

Store `app_id` and `app_secret` securely (platform secret store). The secret
is shown once; if lost, rotate via `POST /v1/apps/rotate-secret`.

## 2. Sign up / log in a user

Send the app credentials as headers on every auth call:

```
X-App-Id: <app_id>
X-App-Secret: <app_secret>
```

```js
const res = await fetch("https://<authforge-host>/v1/auth/login", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-App-Id": APP_ID,
    "X-App-Secret": APP_SECRET,
  },
  body: JSON.stringify({ email, password }),
});
const data = await res.json();
// { user, access_token, access_token_expires_at, refresh_token, token_type }
```

Keep `app_secret` **server-side**. For browser/SPA clients, proxy auth calls
through your backend (or a BFF) so the secret is never exposed.

## 3. Store tokens

- `access_token` — short-lived; attach as `Authorization: Bearer …` on
  requests to your API.
- `refresh_token` — long-lived, single-use; store in an httpOnly cookie or
  secure storage. Persist the *latest* one only.

## 4. Refresh flow

When an API call returns `401` with `code: "token_expired"`:

```js
async function refresh(refreshToken) {
  const res = await fetch("https://<authforge-host>/v1/auth/refresh", {
    method: "POST",
    headers: authHeaders(),            // app credentials
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
  if (res.status === 401) return signOutUser();  // token family revoked
  return res.json(); // new access_token + refresh_token — persist both
}
```

Rules of thumb:

- Refresh **before** `access_token_expires_at` when possible to avoid 401s.
- Refresh tokens are single-use — racing concurrent refreshes will revoke the
  family by design (reuse detection). Serialize refreshes client-side.

## 5. Validate users in your API

Either verify the JWT locally (HS256 with the same `JWT_SECRET` — only
possible if you also control AuthForge's secret), or call:

```
GET /v1/auth/me
Authorization: Bearer <access_token>
```

`200` → user is valid; use `data.id` / `data.email` as your user identity.

## 6. Email verification & password reset

- After signup, AuthForge produces a verification link
  (`{APP_BASE_URL}/v1/auth/verify-email?token=…`). In v1 this is **logged**,
  not emailed — deliver it through your own channel until SMTP integration
  lands.
- "Forgot password": `POST /v1/auth/forgot-password` always returns 200. The
  reset link works via `POST /v1/auth/reset-password` with `{token,
  new_password}` and signs the user out everywhere.

## Multi-tenancy

Each app's user pool is fully isolated: the same email can exist under
different apps with independent passwords and verification state. All tokens
are audience-bound (`aud` = app id), so a token from app A is not valid for
app B.

## Related

- [API Reference](api-reference.md)
- [Security](security.md)
