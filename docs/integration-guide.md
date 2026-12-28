# Integration guide

How to give your app accounts with AuthForge.

```
Browser or phone  ──▶  Your server  ──▶  AuthForge
                       holds the app     holds users
                       secret            and sessions
```

Your **server** talks to AuthForge. The app secret must never reach a browser or a phone
app, where anyone could read it.

## 1. Register your app, once

```sh
curl -X POST https://auth.example.com/v1/apps \
  -H "X-Admin-Key: $ADMIN_API_KEY" -H "Content-Type: application/json" \
  -d '{"name": "Todo App", "owner_email": "dev@example.com"}'
```

The name appears in emails to your users. Store `app_id` and `app_secret` with the other
secrets of your server.

## 2. Sign users up and in

```js
const AUTH = "https://auth.example.com";

async function auth(path, body, req) {
  const res = await fetch(AUTH + path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-App-Id": process.env.AUTH_APP_ID,
      "X-App-Secret": process.env.AUTH_APP_SECRET,
      "X-End-User-IP": req.ip,
      "X-End-User-Agent": req.get("user-agent") ?? "",
    },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw Object.assign(new Error(data.error.message), { code: data.error.code });
  return data;
}

const session = await auth("/v1/auth/login", { email, password }, req);
// { user, access_token, access_token_expires_at, refresh_token, refresh_token_expires_at, … }
```

`/v1/auth/signup` takes and returns the same.

## 3. Keep the tokens

- The **access token** goes with every request to your API and lives 15 minutes.
- The **refresh token** gets a new pair. Keep it in an `HttpOnly`, `Secure`,
  `SameSite=Lax` cookie, or in the secure storage of a phone.

Refresh when the access token is about to expire, or when a request answers `401`:

```js
const next = await auth("/v1/auth/refresh", { refresh_token }, req);
// Store both new tokens. The old refresh token is used up.
```

If refreshing answers `401`, the session is over: show the login page.

**A refresh token works once.** Using it twice looks like theft and ends the session, so
don't refresh twice at the same time. When several requests notice an expired token
together, let the first one refresh and the others wait for it.

## 4. Tell AuthForge who is asking

All your users' requests come from your server, so AuthForge can't tell them apart by
itself. These headers, sent along with the app credentials, are optional but recommended:

| Header             | Used for |
|--------------------|----------|
| `X-End-User-IP`    | Noticing one address that tries many accounts; shown in the list of devices. |
| `X-End-User-Agent` | Shown in the list of devices. |

Send the real address of the user, one address only. Behind a proxy, that means setting up
your framework to trust it (`app.set("trust proxy", 1)` in Express). If you can't be sure of
the address, leave the header out.

## 5. Check users in your API

### On your own, with the public keys

Fast, and works while AuthForge is down. A signed-out user keeps access until the token
expires, 15 minutes at most.

```js
import { createRemoteJWKSet, jwtVerify } from "jose";

const keys = createRemoteJWKSet(new URL("https://auth.example.com/.well-known/jwks.json"));

const { payload } = await jwtVerify(token, keys, {
  algorithms: ["ES256"],
  issuer: "authforge",
  audience: process.env.AUTH_APP_ID, // don't leave this out
});
// payload.sub is the user id, payload.email_verified says whether the address is confirmed
```

```python
import jwt

keys = jwt.PyJWKClient("https://auth.example.com/.well-known/jwks.json")
claims = jwt.decode(token, keys.get_signing_key_from_jwt(token).key,
                    algorithms=["ES256"], issuer="authforge", audience=APP_ID)
```

Without the audience check, your app would accept tokens made for other apps.

### By asking AuthForge

Always up to date, at the cost of a request:

```sh
curl https://auth.example.com/v1/auth/me \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H "X-App-Id: $APP_ID"
```

Send your app id along. AuthForge then refuses a token that belongs to another app.

In both cases, **identify users by `id`** (`sub` in the token), not by email: anyone can sign
up with an address that isn't theirs until it is verified.

## 6. Emails

AuthForge sends the emails. Without further setup, their links open its own pages, where
users confirm their address or choose a new password.

To use pages of your own, set their addresses:

```sh
curl -X PATCH https://auth.example.com/v1/apps/$APP_ID \
  -H "X-Admin-Key: $ADMIN_API_KEY" -H "Content-Type: application/json" \
  -d '{"verify_url": "https://todo.example.com/verify", "reset_url": "https://todo.example.com/reset"}'
```

The link then leads there with `?token=…`. Your page passes the token on:

- `POST /v1/auth/verify-email` with `{"token"}`
- `POST /v1/auth/reset-password` with `{"token", "new_password"}`

Do this when the user presses a button, not when the page opens. Mail scanners open links
too. These two calls need no app credentials.

"Forgot password" is `POST /v1/auth/forgot-password` with `{"email"}`. The answer is the
same whether or not the account exists; your page should be just as vague.

## 7. Let users manage their account

With the user's access token: change the password, list signed-in devices, sign one or all
of them out, delete the account. Changing the password and deleting the account need the
current password too. See the [API reference](api-reference.md#the-users-own-account).

## 8. Manage users from your backend

With the app credentials: list, find, disable and delete users under `/v1/users`. Disabling
signs a user out at once, except where you check tokens on your own (at most 15 minutes).
