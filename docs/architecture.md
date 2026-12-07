# Architecture

AuthForge is a single Rust binary exposing a multi-tenant
Authentication-as-a-Service HTTP API. It is intentionally small: axum for
routing, sqlx against PostgreSQL, no external services.

## High-level flow

```
                ┌──────────────────────────────────────────┐
 Client app ───▶│                AuthForge                 │
 (X-App-Id /    │  axum router ─▶ extractors ─▶ handlers   │──▶ PostgreSQL
  Bearer JWT)   │                    │            │        │    (apps, users,
                │              JWT verify    Argon2id /    │     refresh_tokens,
                │              (HS256)      token hashing  │     verify/reset)
                └──────────────────────────────────────────┘
```

## Request authentication

Two extractors enforce the two credential planes (`src/extractors.rs`):

| Extractor    | Consumes                                | Resolves                                                    |
|--------------|-----------------------------------------|-------------------------------------------------------------|
| `CurrentApp` | `X-App-Id` + `X-App-Secret` headers     | The app row (constant-time secret check)                    |
| `AuthedUser` | `Authorization: Bearer <access_token>`  | The user row (JWT verify: signature, `exp`, `aud`, `iss`)   |

## Module map

```
src/
  main.rs           startup: load config, connect pool, run migrations, serve
  config.rs         env config (Config::from_env)
  router.rs         route table + /health
  state.rs          shared AppState (pool, config, verifiers)
  error.rs          AppError → JSON error envelope
  crypto.rs         Argon2id hashing/verify, random tokens, SHA-256 token hashing
  tokens.rs         JWT issue/verify (HS256)
  extractors.rs     CurrentApp (app authn), AuthedUser (Bearer authn)
  models.rs         shared row/response models
  models_tokens.rs  token models
  routes/
    apps.rs         POST /v1/apps, POST /v1/apps/rotate-secret
    auth.rs         signup, login, refresh
    account.rs      me, verify-email, forgot/reset password, logout(s)
migrations/
  001_init.sql      schema: apps, users, refresh_tokens, verify/reset tokens
```

## Data model (simplified)

```
apps              users                          refresh_tokens
────              ─────                          ──────────────
id            ▶   app_id                         user_id
name              email (unique per app)         app_id
secret_hash       password_hash                  token_hash (SHA-256)
owner_email       email_verified                 expires_at / revoked_at
                  timestamps / soft delete       created_at
```

- `apps` — tenant root; secret stored only as SHA-256.
- `users` — scoped to `app_id`; soft-delete columns preserved.
- `refresh_tokens` — hashed and single-use; reuse of a revoked token revokes
  every token for that user (family-wide defense against theft).

## Key invariants

1. Migrations run automatically at startup (`sqlx::migrate!`), so a fresh
   database self-initializes.
2. No raw refresh/verify/reset tokens or app secrets are ever persisted.
3. An access token never crosses tenants: the `aud` claim must equal the
   authenticating app.
4. Verification and reset links are built from `APP_BASE_URL`.

## Extending

- **Email delivery**: implement the `deliver` hook used in
  `routes/auth.rs` / `routes/account.rs` (SMTP or an email API).
- **Rate limiting**: add `tower` middleware in `router.rs` (slot prepared).
- **Admin gating for app registration**: wrap `POST /v1/apps` behind an
  authenticating proxy or add an admin extractor.

## Related

- [Security](security.md)
- [API Reference](api-reference.md)
