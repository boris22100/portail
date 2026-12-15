CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL,
    is_encrypted BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS vouchers (
    code_hash TEXT PRIMARY KEY NOT NULL,
    code_prefix TEXT NOT NULL,
    duration_minutes BIGINT NOT NULL,
    max_devices BIGINT NOT NULL DEFAULT 1,
    used_count BIGINT NOT NULL DEFAULT 0,
    quota_mb BIGINT,
    up_kbps BIGINT,
    down_kbps BIGINT,
    expires_at BIGINT,
    created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY NOT NULL,
    client_mac TEXT NOT NULL,
    ap_mac TEXT,
    driver_type TEXT NOT NULL,
    auth_method TEXT NOT NULL,
    authorized_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    consent_version TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

INSERT INTO settings (key, value, is_encrypted) VALUES
    ('portal_title', 'Accès Wi-Fi Invité', 0),
    ('portal_subtitle', 'Veuillez vous authentifier pour accéder à Internet.', 0),
    ('primary_color', '#2563eb', 0),
    ('rgpd_notice', 'Conformément au RGPD, seule votre adresse MAC et l''horodatage de connexion sont conservés le temps de la session puis purgés automatiquement.', 0),
    ('default_duration_min', '120', 0)
ON CONFLICT (key) DO NOTHING;
