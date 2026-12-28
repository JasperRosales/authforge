# Security

What AuthForge protects against, how, and where that ends.

## Passwords

- Stored as **Argon2id** hashes (19 MB, 2 passes, own salt), as OWASP recommends.
- New passwords are checked with [zxcvbn](https://github.com/dropbox/zxcvbn), which knows
  common passwords, names, keyboard patterns and the user's own address.
- **Guessing** is limited per account: 10 failures in 15 minutes, counted before the password
  is checked, so parallel attempts don't get around it. The counters are in the database and
  hold for all instances. The downside: someone can keep a user from signing in by failing
  on purpose. Sessions that exist are not affected, and a password reset lifts the block.
- **Trying one password on many accounts** is limited per address, if your app sends
  `X-End-User-IP`.

## Who has an account

- Login gives the same answer in the same time for an unknown address and a wrong password.
- "Forgot password" answers before it looks the address up.
- Signup does say when an address is taken. Limit it in your app if that matters to you.

## Tokens

| Token               | Form            | Lives      | In the database |
|---------------------|-----------------|------------|-----------------|
| Access token        | ES256 JWT       | 15 minutes | not stored      |
| Refresh token       | 384 random bits | 30 days, works once | SHA-256 hash |
| Link in an email    | 256 random bits | 1 hour (reset), 24 hours (verify), works once | SHA-256 hash |
| App secret          | 256 random bits | until rotated | SHA-256 hash |
| Private signing key | P-256           | until rotated | AES-256-GCM, key derived from `JWT_SECRET` |

Someone who steals the database can't sign in as anyone. They do get email addresses and
password hashes, and weak passwords can be cracked from those.

**Claims:** `sub` user, `aud` app, `sid` session, `iss`, `iat`, `exp`, `email_verified`.

**Reuse.** Each refresh replaces the refresh token. If an old one shows up, there are two
copies, and AuthForge can't know which one is the thief: the session ends and the user signs
in again. Using a token up is a single database statement, so of several attempts at the same
moment one succeeds.

**Signing out** ends the session, and with it all its tokens, at once. The exception is an app
that checks tokens on its own: it accepts an access token until it expires.

**Keys** are published at `/.well-known/jwks.json`. Rotate them with
`POST /v1/signing-keys/rotate`. If `JWT_SECRET` leaks, change it: the next start replaces the
signing key, and tokens signed with the old one stop working.

## Between apps

- Every query on users and sessions is limited to the app that asks.
- A token names its app. Apps that send `X-App-Id` to `/v1/auth/me`, or check `aud`
  themselves, are safe from tokens made for another app.
- Only the holder of `ADMIN_API_KEY` can register apps.

## Emails

- Opening a link changes nothing; pressing the button does. Mail scanners open every link.
  Otherwise, signing up with someone else's address could get it verified by their scanner.
- A reset ends all sessions and all other reset links. Every password change is announced
  by email.
- The pages have no scripts, can't be framed, and don't pass the link on to other sites.

## In operation

- Links, tokens and passwords are never logged, unless `EMAIL_LOG_LINKS` is on.
- Errors inside are logged in full and reported as `internal_error`.
- The log has an audit trail under the target `authforge::audit`: `login`, `login_failed`, `signup`,
  `password_changed`, `password_reset`, `refresh_token_reused`, `rate_limited`,
  `app_secret_rotated` and others, with app, user and address where known.
- Requests have limits for size (32 KB) and time (30 seconds). Password hashing never uses
  more than one task per CPU core, so a rush of logins doesn't block other requests.

## What it doesn't do

- **No two-factor authentication.** A password that was phished is enough to sign in.
- **No HTTPS of its own.** Run it behind a platform or proxy that provides it.
- **No protection against floods.** That is the job of the proxy in front.
- **Verified addresses are not enforced.** A new user can sign in right away; your app
  decides what `email_verified: false` may do.
