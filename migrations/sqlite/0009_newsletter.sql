-- Newsletter consentie : e-mails collectés sur le portail (opt-in explicite).
-- Minimisation : aucun lien avec la MAC ou la session ; l'e-mail est chiffré
-- au repos (AES-256-GCM, clé maître).
CREATE TABLE IF NOT EXISTS newsletter (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email_encrypted TEXT NOT NULL,
    consent_version TEXT NOT NULL DEFAULT 'v1',
    consented_at INTEGER NOT NULL,
    site TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_newsletter_consented ON newsletter(consented_at);
