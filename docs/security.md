# Security

How AuthForge protects credentials, tokens, and tenants.

## Password storage

- Passwords are hashed with **Argon2id** (via the `argon2` crate) with a
  per-password random salt.
- Login for *unknown* emails runs a dummy hash verification to flatten timing
  and prevent user enumeration through response latency.

## Token design

| Token         | Format               | Lifetime (default) | Storage                                          |
|---------------|----------------------|--------------------|---------------------------------------------------|
| Access token  | JWT (HS256)          | 15 min             | Stateless; not stored server-side                 |
| Refresh token | Opaque random string | 30 days            | Stored **hashed (SHA-256)** in `refresh_tokens`   |
| App secret    | Random string        | until rotated      | Stored **hashed (SHA-256)** in `apps`             |
| Verify/reset  | Random token in link | per policy         | Stored hashed                                     |

Raw token values exist only at issue time. A database leak therefore does not
expose usable credentials.

### Refresh-token rotation & reuse detection

- Every refresh issues a new refresh token and revokes the old one
  (single-use).
- Presenting an already-revoked (previously used) refresh token is treated as
  theft: **all refresh tokens for that user are revoked** (the whole token
  family), forcing a fresh login on all devices.

### Access-token claims

```
sub  user id (uuid)
aud  app id (uuid)   — tokens are scoped to one app
iss  JWT_ISSUER (default "authforge")
iat / exp  issue & expiry
```

Signing is HS256 with `JWT_SECRET`. JWKS/RS256 support is a natural next
step.

## Tenant isolation

- Users are unique per app: `UNIQUE (app_id, email)`.
- Every token carries the app id as `aud`; extractors reject tokens whose
  audience does not match the authenticating app.
- App secrets are compared in **constant time** (`subtle` crate).

## Session & account controls

- `POST /v1/auth/logout` revokes one refresh token.
- `POST /v1/auth/logout-all` revokes every session for the user.
- Password reset revokes all sessions ("logout everywhere").
- `POST /v1/auth/forgot-password` always returns 200 — no user enumeration.

## Hardened defaults

- The service binary/container runs as an unprivileged user.
- Database errors are logged internally but returned to clients as a generic
  `internal_error` — no schema leakage.

## Known gaps (v1)

See [Limitations](../README.md#current-limitations-v1) in the README:

- Verification / reset links are logged rather than emailed.
- `POST /v1/apps` (app registration) is an open bootstrap endpoint.
- No rate limiting yet (a tower middleware slot is ready for it).

## Related

- [Configuration](configuration.md) — `JWT_SECRET`, TTLs
- [API Reference](api-reference.md)
