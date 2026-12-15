CREATE TABLE IF NOT EXISTS pending_authorizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_mac TEXT NOT NULL,
    ap_mac TEXT,
    site TEXT NOT NULL DEFAULT '',
    duration_minutes INTEGER NOT NULL,
    up_kbps INTEGER,
    down_kbps INTEGER,
    quota_mb INTEGER,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_pending_created ON pending_authorizations(created_at);
