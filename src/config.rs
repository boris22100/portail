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
    /// Constructeur actif : unifi (défaut), omada, meraki, mist, aruba,
    /// catalyst, huawei — ou « none » (mode DRY-RUN).
    pub driver: String,
    pub omada_url: Option<String>,
    pub omada_controller_id: Option<String>,
    pub omada_operator_name: Option<String>,
    pub omada_operator_password: Option<String>,
    pub omada_insecure_tls: bool,
    pub meraki_api_key: Option<String>,
    pub meraki_network_id: Option<String>,
    pub meraki_ssid_number: Option<u8>,
    pub meraki_base_url: Option<String>,
    pub mist_api_secret: Option<String>,
    pub mist_wlan_id: Option<String>,
    pub mist_portal_url: Option<String>,
    pub aruba_auth_url: Option<String>,
    pub radius_secret: Option<String>,
    pub radius_listen: String,
    pub huawei_ac_endpoint: Option<String>,
    pub huawei_secret: Option<String>,
    /// TLS natif : chemins des fichiers PEM (certificat + clé). Les paires
    /// doivent être définies ensemble, sinon fail-fast au démarrage.
    pub portal_tls_cert: Option<String>,
    pub portal_tls_key: Option<String>,
    pub admin_tls_cert: Option<String>,
    pub admin_tls_key: Option<String>,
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

        let portal_tls_cert = env::var("PORTAL_TLS_CERT").ok().filter(|s| !s.is_empty());
        let portal_tls_key = env::var("PORTAL_TLS_KEY").ok().filter(|s| !s.is_empty());
        let admin_tls_cert = env::var("ADMIN_TLS_CERT").ok().filter(|s| !s.is_empty());
        let admin_tls_key = env::var("ADMIN_TLS_KEY").ok().filter(|s| !s.is_empty());
        if portal_tls_cert.is_some() != portal_tls_key.is_some() {
            anyhow::bail!(
                "PORTAL_TLS_CERT et PORTAL_TLS_KEY doivent être définis ensemble (TLS natif du portail)"
            );
        }
        if admin_tls_cert.is_some() != admin_tls_key.is_some() {
            anyhow::bail!(
                "ADMIN_TLS_CERT et ADMIN_TLS_KEY doivent être définis ensemble (TLS natif de l'admin)"
            );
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
            portal_tls_cert,
            portal_tls_key,
            admin_tls_cert,
            admin_tls_key,
            trust_proxy_headers: env::var("TRUST_PROXY_HEADERS")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
            force_secure_cookies: env::var("FORCE_SECURE_COOKIES")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
            driver: env::var("DRIVER")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let unifi = env::var("UNIFI_URL")
                        .ok()
                        .filter(|s| !s.is_empty())
                        .is_some()
                        && env::var("UNIFI_USER")
                            .ok()
                            .filter(|s| !s.is_empty())
                            .is_some()
                        && env::var("UNIFI_PASS")
                            .ok()
                            .filter(|s| !s.is_empty())
                            .is_some();
                    if unifi {
                        "unifi".into()
                    } else {
                        "none".into()
                    }
                }),
            omada_url: env::var("OMADA_URL").ok().filter(|s| !s.is_empty()),
            omada_controller_id: env::var("OMADA_CONTROLLER_ID")
                .ok()
                .filter(|s| !s.is_empty()),
            omada_operator_name: env::var("OMADA_OPERATOR_NAME")
                .ok()
                .filter(|s| !s.is_empty()),
            omada_operator_password: env::var("OMADA_OPERATOR_PASSWORD")
                .ok()
                .filter(|s| !s.is_empty()),
            omada_insecure_tls: env::var("OMADA_INSECURE_TLS")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
            meraki_api_key: env::var("MERAKI_API_KEY").ok().filter(|s| !s.is_empty()),
            meraki_network_id: env::var("MERAKI_NETWORK_ID").ok().filter(|s| !s.is_empty()),
            meraki_ssid_number: env::var("MERAKI_SSID_NUMBER")
                .ok()
                .and_then(|v| v.parse().ok()),
            meraki_base_url: env::var("MERAKI_BASE_URL").ok().filter(|s| !s.is_empty()),
            mist_api_secret: env::var("MIST_API_SECRET").ok().filter(|s| !s.is_empty()),
            mist_wlan_id: env::var("MIST_WLAN_ID").ok().filter(|s| !s.is_empty()),
            mist_portal_url: env::var("MIST_PORTAL_URL").ok().filter(|s| !s.is_empty()),
            aruba_auth_url: env::var("ARUBA_AUTH_URL").ok().filter(|s| !s.is_empty()),
            radius_secret: env::var("RADIUS_SECRET").ok().filter(|s| !s.is_empty()),
            radius_listen: env::var("RADIUS_LISTEN").unwrap_or_else(|_| "0.0.0.0:1812".into()),
            huawei_ac_endpoint: env::var("HUAWEI_AC_ENDPOINT")
                .ok()
                .filter(|s| !s.is_empty()),
            huawei_secret: env::var("HUAWEI_SECRET").ok().filter(|s| !s.is_empty()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_from(envs: &[(&str, &str)]) -> AppConfig {
        let dir = std::env::temp_dir().join(format!(
            "portail-cfg-test-{}",
            env::var("RUST_TEST_THREADS").unwrap_or_else(|_| "1".into())
        ));
        std::fs::create_dir_all(&dir).expect("répertoire temporaire créé");
        let key_file = dir.join("master.key");
        std::fs::write(
            &key_file,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .expect("clé écrite");
        unsafe { env::set_var("MASTER_KEY_FILE", &key_file) };
        unsafe { env::set_var("ADMIN_USER", "admin") };
        unsafe { env::set_var("ADMIN_PASSWORD", "MotDePasseDeTestSolide1!") };
        env::remove_var("DRIVER");
        for (key, _) in envs {
            unsafe { env::remove_var(key) };
        }
        for (key, value) in envs {
            unsafe { env::set_var(key, value) };
        }
        AppConfig::from_env().expect("configuration valide")
    }

    #[test]
    fn driver_par_defaut_unifi_si_variables_pleines() {
        let cfg = config_from(&[
            ("UNIFI_URL", "https://unifi.local"),
            ("UNIFI_USER", "svc"),
            ("UNIFI_PASS", "secret"),
        ]);
        assert_eq!(cfg.driver, "unifi");
    }

    #[test]
    fn driver_par_defaut_none_sans_unifi() {
        let cfg = config_from(&[]);
        assert_eq!(cfg.driver, "none");
        assert_eq!(cfg.radius_listen, "0.0.0.0:1812");
    }

    #[test]
    fn driver_explicite_invalide_rejete() {
        env::remove_var("DRIVER");
        unsafe { env::set_var("DRIVER", "inconnu") };
        unsafe {
            env::set_var(
                "MASTER_KEY_FILE",
                std::env::temp_dir().join("portail-cfg-test-unknown.key"),
            );
        }
        std::fs::write(
            std::env::temp_dir().join("portail-cfg-test-unknown.key"),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .expect("clé écrite");
        assert!(AppConfig::from_env().is_err());
    }
}
