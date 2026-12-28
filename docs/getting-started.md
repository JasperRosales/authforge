# Getting started

## You need

- **Rust** 1.85 or newer
- **PostgreSQL** 14 or newer: local, Neon, Supabase or any other

## 1. Get the code

```sh
git clone https://github.com/JasperRosales/authforge.git
cd authforge
cp .env.example .env
```

## 2. Fill in `.env`

| Variable        | Value                                                                  |
|-----------------|------------------------------------------------------------------------|
| `DATABASE_URL`  | For example `postgresql://user:pass@host/db?sslmode=require`           |
| `JWT_SECRET`    | A random value: `openssl rand -base64 48`                              |
| `ADMIN_API_KEY` | Another random value, made the same way. You need it to register apps. |

The example also sets `EMAIL_LOG_LINKS=true`, so links that would be emailed appear in the
log. That is for development only.

## 3. Run

```sh
cargo run --release
curl http://localhost:8080/ready    # ok
```

The tables are created on the first start. If a setting is wrong, the server says which
and stops.

## 4. Register an app

```sh
curl -X POST http://localhost:8080/v1/apps \
  -H "X-Admin-Key: $ADMIN_API_KEY" -H "Content-Type: application/json" \
  -d '{"name": "Todo App", "owner_email": "dev@example.com"}'
```

Keep the `app_secret` from the answer: it is not shown again. If it gets lost,
`POST /v1/apps/{id}/rotate-secret` makes a new one.

## 5. Try it

```sh
curl -X POST http://localhost:8080/v1/auth/signup \
  -H "X-App-Id: $APP_ID" -H "X-App-Secret: $APP_SECRET" -H "Content-Type: application/json" \
  -d '{"email": "ana@example.com", "password": "tall ships sail west"}'
```

The log now shows a link to confirm the address. Open it and press the button.

## Next

- [Integration guide](integration-guide.md): connect a real app
- [Configuration](configuration.md): settings, and what to check before going live
