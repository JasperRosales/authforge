# Upgrading from 0.1 to 0.2

Apps, users, passwords and sessions are kept. Nobody has to sign in again.

## Before you deploy

1. **Check `JWT_SECRET`.** It must have at least 32 characters now. A shorter one stops the
   new version from starting, before it changes anything. Changing it is safe: clients refresh
   and carry on.
2. **Set `ADMIN_API_KEY`** if you want to register or change apps. Existing apps work
   without it.
3. **Set up [email](configuration.md#email).** Version 0.1 wrote the links to the log. That
   is off unless you set `EMAIL_LOG_LINKS=true`, so without a mail server nobody can reset a
   password.
4. Wrong numbers in settings, such as `PORT=abc`, used to be ignored. Now they are errors.

Deploy at a quiet moment. The new version updates the database when it starts, and an 0.1
instance that is still running then answers some requests with errors until it is replaced.

## What your apps will notice

| Change | What to do |
|--------|------------|
| Access tokens are signed with **ES256** instead of HS256. | Nothing, if you use `/v1/auth/me`. If your app checks tokens with `JWT_SECRET`, switch to the [published keys](integration-guide.md#5-check-users-in-your-api) and stop sharing that secret. |
| Access tokens from 0.1 answer `token_expired`. | Nothing: clients refresh, as they do every 15 minutes. |
| `POST /v1/apps` needs `X-Admin-Key`. | Send it. |
| `GET /v1/auth/verify-email` opens a page with a button instead of verifying. | If your own code called it, send `POST` with `{"token"}` instead. |
| Easily guessed passwords are refused with `422`. | Show the message. Existing passwords keep working. |
| New answers: `429 rate_limited`, `403 account_disabled`, `503 unavailable`. | Handle them. `Retry-After` says how long to wait. |
| Reusing a refresh token ends that session, not all sessions of the user. | Nothing. |
| Signing out ends the access token too. | Nothing. |

## Going back

Version 0.1 refuses to start on a database that 0.2 has updated. It can use the new tables,
so removing the record of the update is enough:

```sql
DELETE FROM _sqlx_migrations WHERE version = 2;
```

Sessions started with 0.2 then behave like any other in 0.1. Before upgrading again, you
have to undo the changes in `migrations/002_sessions_keys_limits.sql` by hand, so take a
backup first.

From 0.2 on, a version starts even if a newer one has already updated the database.
