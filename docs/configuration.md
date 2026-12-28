# Configuration

Settings are environment variables. A `.env` file in the working directory is read too.
If something is missing or wrong, the server lists every problem and doesn't start.

## Required

| Variable       | Description |
|----------------|-------------|
| `DATABASE_URL` | PostgreSQL address. Add `?sslmode=require` for a managed database. |
| `JWT_SECRET`   | At least 32 random characters. Encrypts the token signing keys stored in the database. Changing it replaces the keys: current access tokens stop working, and clients refresh and carry on. |

## Recommended

| Variable        | Default                 | Description |
|-----------------|-------------------------|-------------|
| `ADMIN_API_KEY` | –                       | At least 32 characters, sent as `X-Admin-Key` to manage apps. While it isn't set, nobody can register or change apps; the ones that exist keep working. |
| `APP_BASE_URL`  | `http://localhost:8080` | Public address of this service. Links in emails start with it. |

## Email

Set the mail server and the sender. Without them no email is sent: addresses can't be
verified, and forgotten passwords can't be reset.

| Variable          | Description |
|-------------------|-------------|
| `SMTP_URL`        | Your mail server: `smtps://user:password@host` or `smtp://user:password@host:587?tls=required`. Escape special characters in the password (`@` is `%40`). |
| `EMAIL_FROM`      | The sender, such as `My App <no-reply@example.com>`. |
| `EMAIL_LOG_LINKS` | `true` writes the links to the log when no mail server is set. Development only: anyone who reads such a link can take over the account. |

Hosting platforms, free plans above all, may block the usual mail ports 25, 465 and 587. Many
mail services also listen on 2525: `smtp://user:password@host:2525?tls=required`.

Messages are tried up to four times within a minute. They wait in memory, so a crash loses
those still waiting; users can ask for another.

## Optional

| Variable                   | Default     | Description |
|----------------------------|-------------|-------------|
| `HOST`                     | `127.0.0.1` | Address to listen on. Use `0.0.0.0` on a hosting platform. |
| `PORT`                     | `8080`      | Port to listen on. |
| `JWT_ISSUER`               | `authforge` | The `iss` claim of access tokens. |
| `ACCESS_TOKEN_TTL_SECS`    | `900`       | How long an access token works, 60–86400. |
| `REFRESH_TOKEN_TTL_DAYS`   | `30`        | How long a user can stay away before having to sign in again, 1–365. |
| `PASSWORD_MIN_LENGTH`      | `8`         | 8–64. Easily guessed passwords are refused at any length. |
| `DATABASE_MAX_CONNECTIONS` | `10`        | Per instance. |
| `RUST_LOG`                 | `info,sqlx=warn` | [Log filter](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html). Below `authforge=info`, the audit trail is lost. |
| `LOG_FORMAT`               | –           | `json` for one JSON object per line. |

## Before going live

- [ ] `JWT_SECRET` and `ADMIN_API_KEY` are different random values, stored as secrets of the
      platform.
- [ ] The service is only reachable over **HTTPS**, through your platform or a reverse proxy.
      AuthForge itself speaks plain HTTP.
- [ ] `APP_BASE_URL` is that HTTPS address.
- [ ] A mail server is set, `EMAIL_LOG_LINKS` isn't, and a test signup got its email.
- [ ] The database has backups. It holds everything there is to lose.
- [ ] The platform checks `/health`. Use `/ready` to also check the database; a frequent
      check keeps a serverless database such as Neon from going to sleep.
- [ ] Your apps send `X-End-User-IP`, so that one attacker trying many accounts is noticed.
      See the [integration guide](integration-guide.md#4-tell-authforge-who-is-asking).
- [ ] The proxy limits requests per address. AuthForge limits guessing, not floods.
