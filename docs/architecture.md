# Architecture

One Rust program and one PostgreSQL database. There is no cache, queue or other service, and
nothing is kept in memory that another instance would need, so you can run several.

```
 app server ──▶ router ──▶ extractors ──▶ handlers ──▶ PostgreSQL
                id, log,   who is it?     sessions,
                limits                    limits, tokens ──▶ email provider
```

## Modules

```
src/
  main.rs         start and stop
  config.rs       settings from the environment, checked together
  router.rs       routes; request id, time limit, log line and headers around each request
  extractors.rs   Admin, CurrentApp, AuthedUser: who is making the request
  sessions.rs     starting, refreshing and ending sessions
  tokens.rs       signing keys, access tokens, JWKS
  crypto.rs       passwords, random tokens, encryption of the signing keys
  limits.rs       attempt counters
  email.rs        messages and their delivery
  validate.rs     addresses, names, HTML escaping
  state.rs        what handlers share; clearing out expired rows
  error.rs        AppError, and how it looks to callers
  routes/
    auth.rs       signup, login, refresh, logout
    account.rs    the user's own account; verification and reset
    users.rs      an app's users
    apps.rs       apps and signing keys
    pages.rs      the pages that emails link to
migrations/       applied at startup, in order
tests/api.rs      end-to-end tests on a real database
```

## Tables

| Table                 | One row for each |
|-----------------------|------------------|
| `apps`                | registered app |
| `users`               | account; an address is unique within its app |
| `sessions`            | signed-in device |
| `refresh_tokens`      | refresh token ever issued in a session, until it would have expired |
| `verification_tokens` | link sent by email |
| `signing_keys`        | signing key: one active, others retired |
| `rate_limits`         | attempt counter; its key is a hash |

## Decisions worth knowing

- **What must happen once is one SQL statement.** Using up a refresh token, a link or an
  attempt is an `UPDATE … WHERE not used yet`. Postgres makes parallel attempts wait for each
  other, so no code has to. The tests try each of these many times at once.
- **The session decides, not the token.** `AuthedUser` checks the token, then looks the
  session up. That one query also covers disabled users and deleted apps.
- **A password change updates the user first and then ends the sessions**, in one
  transaction. Starting a session checks that the password is still the same. So no session
  started with the old password can survive.
- **Queries name their columns.** Postgres rejects a prepared `SELECT *` after a migration
  adds a column, which would break the running instances during every deploy.
- **Password hashing has its own queue,** with one slot per CPU core. After ten seconds in
  the queue, the answer is `503`.
- **Clean-up happens when someone signs in,** once an hour at most. A timer would keep a
  serverless database awake.
- **Keys are read again every five minutes,** when they are used. That is how instances
  notice a rotation; retired keys stay published long enough for all of them.

## Changing the schema

Add a file to `migrations/`; never edit one that has been released. Old instances keep running
during a deploy, so add columns as nullable or with a default, and remove a column only one
release after the last code that used it.
