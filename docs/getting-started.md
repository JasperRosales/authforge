# Getting Started

Quick-start guide for running AuthForge locally and in production.

## Prerequisites

- **Rust** 1.85+ (`rustup` recommended)
- **PostgreSQL** 14+ (local, Neon, Supabase, or any managed Postgres)

## 1. Get the code

```sh
git clone https://github.com/JasperRosales/authforge.git
cd authforge
```

## 2. Create a database

Any Postgres instance works. Migrations (`migrations/001_init.sql`) are applied
**automatically on startup** via `sqlx::migrate!`.

Example with Neon:

```sh
neonctl projects create --name authforge
# copy the pooled connection string for the next step
```

## 3. Configure

```sh
cp .env.example .env
```

Edit `.env` and set the two required values:

| Variable       | Required | Notes                                                 |
|----------------|----------|-------------------------------------------------------|
| `DATABASE_URL` | yes      | e.g. `postgresql://user:pass@host/db?sslmode=require` |
| `JWT_SECRET`   | yes      | Long random string, ≥ 32 chars                        |

All other variables have sensible defaults — see
[Configuration](configuration.md) for the full list.

Generate a strong secret:

```sh
openssl rand -base64 48
```

## 4. Run

```sh
cargo run
```

The server listens on `http://127.0.0.1:8080` by default. Verify it is up:

```sh
curl http://localhost:8080/health   # → "ok"
```

## 5. Register your first app

```sh
curl -X POST http://localhost:8080/v1/apps \
  -H "Content-Type: application/json" \
  -d '{"name": "Todo App", "owner_email": "dev@example.com"}'
```

Save the returned `app_id` and `app_secret` — the secret is shown **only once**.
You can now start calling the auth endpoints with the `X-App-Id` and
`X-App-Secret` headers. See the [API Reference](api-reference.md).

## Next steps

- [Integration Guide](integration-guide.md) — wire your client app to AuthForge
- [API Reference](api-reference.md) — every endpoint, request and response
- [Configuration](configuration.md) — all environment variables
- [Architecture](architecture.md) — how the codebase is organized
