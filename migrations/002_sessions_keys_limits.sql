-- Only adds things, so nothing that version 0.1 stored is lost and it can still use
-- this schema. (An instance of 0.1 that is running at this moment gets errors until
-- its connections are renewed: it uses SELECT *, which Postgres won't re-plan.)

-- One row per signed-in device. Revoking the session ends its access tokens and
-- its refresh tokens at once.
CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id UUID NOT NULL REFERENCES apps(id),
    ip TEXT,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);
CREATE INDEX idx_sessions_user ON sessions (user_id);

-- NULL for tokens issued by version 0.1; they get a session when next used.
ALTER TABLE refresh_tokens ADD COLUMN session_id UUID REFERENCES sessions(id) ON DELETE CASCADE;
CREATE INDEX idx_refresh_tokens_session ON refresh_tokens (session_id);
CREATE INDEX idx_refresh_tokens_expiry ON refresh_tokens (expires_at);
CREATE INDEX idx_verification_tokens_expiry ON verification_tokens (expires_at);

ALTER TABLE users ADD COLUMN disabled_at TIMESTAMPTZ;
CREATE INDEX idx_users_app_id ON users (app_id, id);
-- An address becomes free again once its account is deleted.
CREATE UNIQUE INDEX users_app_email_live ON users (app_id, email) WHERE deleted_at IS NULL;
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_app_id_email_key;
DROP INDEX IF EXISTS idx_users_app_email;

ALTER TABLE apps ADD COLUMN verify_url TEXT;
ALTER TABLE apps ADD COLUMN reset_url TEXT;
-- The secret before the last rotation, while it is still accepted.
ALTER TABLE apps ADD COLUMN previous_secret_hash TEXT;
ALTER TABLE apps ADD COLUMN previous_secret_expires_at TIMESTAMPTZ;

-- Keys that sign access tokens. Private keys are encrypted with JWT_SECRET.
CREATE TABLE signing_keys (
    kid TEXT PRIMARY KEY,
    private_key BYTEA NOT NULL,
    public_x TEXT NOT NULL,
    public_y TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys ((TRUE)) WHERE retired_at IS NULL;

-- Attempt counters, shared by all instances. Keys are hashes, so no addresses here.
CREATE TABLE rate_limits (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    resets_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_rate_limits_expiry ON rate_limits (resets_at);
