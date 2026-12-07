# Configuration

AuthForge is configured entirely through environment variables. A `.env` file
in the project root is loaded automatically at startup (via `dotenvy`).

## Variables

| Variable                 | Required | Default                 | Description |
|--------------------------|----------|-------------------------|-------------|
| `DATABASE_URL`           | ✅ yes   | –                       | Postgres connection string. Include `?sslmode=require` for managed databases. |
| `JWT_SECRET`             | ✅ yes   | –                       | HMAC key for access-token signing (HS256). Use ≥ 32 random chars. Rotating it invalidates all outstanding access tokens. |
| `HOST`                   | no       | `127.0.0.1`             | Bind address. Use `0.0.0.0` in containers/PaaS. |
| `PORT`                   | no       | `8080`                  | Listen port. |
| `JWT_ISSUER`             | no       | `authforge`             | `iss` claim on access tokens. |
| `ACCESS_TOKEN_TTL_SECS`  | no       | `900` (15 min)          | Access-token lifetime. |
| `REFRESH_TOKEN_TTL_DAYS` | no       | `30`                    | Refresh-token lifetime. Refresh tokens are single-use and rotate on every refresh. |
| `APP_BASE_URL`           | no       | `http://localhost:8080` | Base URL used when building verification / password-reset links. Set to your public URL in production. |
| `RUST_LOG`               | no       | –                       | tracing filter, e.g. `authforge=info,tower_http=info`. |

## Production checklist

- [ ] `JWT_SECRET` is a long random value, stored as a platform secret (never
      committed).
- [ ] `DATABASE_URL` points at a pooled connection string with `sslmode=require`.
- [ ] `APP_BASE_URL` is the public HTTPS URL of the service (links in
      verification / reset emails are built from it).
- [ ] `POST /v1/apps` is protected — it is currently an open bootstrap endpoint;
      place an authenticating proxy in front of it or restrict network access.
- [ ] Wire real email delivery for verification / reset links (they are logged
      today — see [Security](security.md)).

## Related

- [Getting Started](getting-started.md)
- [API Reference](api-reference.md)
