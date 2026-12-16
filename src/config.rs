use anyhow::{Context, Result};
use std::{env, fs};

#[derive(Clone)]
pub struct AppConfig {
    pub db_path: String,
    pub db_backend: String,
    pub database_url: Option<String>,
    pub portal_listen: String,
    pub admin_listen: String,
    pub master_key: [u8; 32],
    pub admin_user: String,
    pub admin_password: String,
    pub unifi_url: Option<String>,
    pub unifi_user: Option<String>,
    pub unifi_pass: Option<String>,
    pub unifi_is_os: bool,
    pub unifi_insecure_tls: bool,
    pub gdpr_retention_extra_sec: i64,
    pub audit_retention_sec: i64,
    pub allowed_redirect_hosts: Vec<String>,
    pub syslog_host: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_token: Option<String>,
    pub trust_proxy_headers: bool,
    pub force_secure_cookies: bool,
}

impl AppConfig {
    pub fn from_env() -> Result<Self> {
        let key_file = env::var("MASTER_KEY_FILE").unwrap_or_else(|_| "secrets/master.key".into());
        let key_hex = fs::read_to_string(&key_file)
            .with_context(|| format!("Impossible de lire la clé maître: {key_file}"))?;
        let key_bytes = hex::decode(key_hex.trim()).context("Clé maître hex invalide")?;
        let master_key: [u8; 32] = key_bytes.try_into().map_err(|_| {
            anyhow::anyhow!("La clé maître doit faire exactement 32 octets (64 chars hex)")
        })?;

        const WEAK_DEFAULTS: &[&str] = &[
            "ChangeMeStrongPass!",
            "ChangeMeSuperSecret!",
            "ChangeMeSuperSecret2026!",
            "admin",
            "password",
            "12345678",
        ];
        let admin_user = env::var("ADMIN_USER").unwrap_or_else(|_| "admin".into());
        {
            let valid = !admin_user.is_empty()
                && admin_user.len() <= 64
                && admin_user
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
            if !valid {
                anyhow::bail!(
                    "ADMIN_USER invalide : 1 à 64 caractères parmi [A-Za-z0-9._-] (utilisé dans l'URI otpauth et les journaux)"
                );
            }
        }
        let admin_password = env::var("ADMIN_PASSWORD")
            .context("ADMIN_PASSWORD doit être défini explicitement : aucune valeur par défaut n'est acceptée en production")?;
        if admin_password.len() < 12 {
            anyhow::bail!("ADMIN_PASSWORD doit contenir au moins 12 caractères");
        }
        if WEAK_DEFAULTS.contains(&admin_password.as_str()) {
            anyhow::bail!("ADMIN_PASSWORD correspond à un mot de passe par défaut connu : choisissez-en un autre");
        }

        Ok(Self {
            db_path: env::var("DB_PATH").unwrap_or_else(|_| "data/portal.db".into()),
            db_backend: {
                let backend = env::var("DB_BACKEND").unwrap_or_else(|_| "sqlite".into());
                if backend != "sqlite" && backend != "postgres" {
                    anyhow::bail!("DB_BACKEND doit valoir 'sqlite' ou 'postgres', pas '{backend}'");
                }
                backend
            },
            database_url: env::var("DATABASE_URL").ok().filter(|s| !s.is_empty()),
            portal_listen: env::var("PORTAL_LISTEN").unwrap_or_else(|_| "0.0.0.0:8080".into()),
            admin_listen: env::var("ADMIN_LISTEN").unwrap_or_else(|_| "0.0.0.0:8081".into()),
            master_key,
            admin_user,
            admin_password,
            unifi_url: env::var("UNIFI_URL").ok().filter(|s| !s.is_empty()),
            unifi_user: env::var("UNIFI_USER").ok().filter(|s| !s.is_empty()),
            unifi_pass: env::var("UNIFI_PASS").ok().filter(|s| !s.is_empty()),
            unifi_is_os: env::var("UNIFI_IS_OS")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(true),
            unifi_insecure_tls: env::var("UNIFI_INSECURE_TLS")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
            gdpr_retention_extra_sec: env::var("GDPR_RETENTION_EXTRA_SEC")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3600),
            audit_retention_sec: env::var("AUDIT_RETENTION_DAYS")
                .ok()
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(365)
                .max(1)
                * 86400,
            allowed_redirect_hosts: env::var("ALLOWED_REDIRECT_HOSTS")
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.trim_start_matches("http://")
                        .trim_start_matches("https://")
                        .to_ascii_lowercase()
                })
                .collect(),
            syslog_host: env::var("SYSLOG_HOST").ok().filter(|s| !s.is_empty()),
            webhook_url: env::var("WEBHOOK_URL").ok().filter(|s| !s.is_empty()),
            webhook_token: env::var("WEBHOOK_TOKEN").ok().filter(|s| !s.is_empty()),
            trust_proxy_headers: env::var("TRUST_PROXY_HEADERS")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
            force_secure_cookies: env::var("FORCE_SECURE_COOKIES")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
        })
    }
}
