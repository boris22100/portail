CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL,
    is_encrypted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS vouchers (
    code_hash TEXT PRIMARY KEY NOT NULL,
    code_prefix TEXT NOT NULL,
    duration_minutes INTEGER NOT NULL,
    max_devices INTEGER NOT NULL DEFAULT 1,
    used_count INTEGER NOT NULL DEFAULT 0,
    quota_mb INTEGER,
    up_kbps INTEGER,
    down_kbps INTEGER,
    expires_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY NOT NULL,
    client_mac TEXT NOT NULL,
    ap_mac TEXT,
    driver_type TEXT NOT NULL,
    auth_method TEXT NOT NULL,
    authorized_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consent_version TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- Valeurs par défaut du portail
INSERT OR IGNORE INTO settings (key, value, is_encrypted) VALUES
    ('portal_title', 'Accès Wi-Fi Invité', 0),
    ('portal_subtitle', 'Veuillez vous authentifier pour accéder à Internet.', 0),
    ('primary_color', '#2563eb', 0),
    ('rgpd_notice', 'Conformément au RGPD, seule votre adresse MAC et l''horodatage de connexion sont conservés le temps de la session puis purgés automatiquement.', 0),
    ('default_duration_min', '120', 0);
