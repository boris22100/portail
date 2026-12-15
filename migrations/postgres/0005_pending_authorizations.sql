CREATE TABLE IF NOT EXISTS pending_authorizations (
    id BIGSERIAL PRIMARY KEY,
    client_mac TEXT NOT NULL,
    ap_mac TEXT,
    site TEXT NOT NULL DEFAULT '',
    duration_minutes BIGINT NOT NULL,
    up_kbps BIGINT,
    down_kbps BIGINT,
    quota_mb BIGINT,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_pending_created ON pending_authorizations(created_at);
