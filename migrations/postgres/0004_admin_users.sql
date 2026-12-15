ALTER TABLE admin_sessions ADD COLUMN username TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS admin_users (
    username TEXT PRIMARY KEY NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'observer')),
    totp_secret TEXT,
    created_at BIGINT NOT NULL,
    last_login BIGINT
);
