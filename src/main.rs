use crate::db::DbPool;
use anyhow::{Context, Result};
use axum::serve::ListenerExt;
use captive_portal::drivers::{
    aruba::ArubaDriver, catalyst::CatalystDriver, huawei::HuaweiDriver, meraki::MerakiDriver,
    mist::MistDriver, omada::OmadaDriver, unifi::UnifiDriver, CaptiveDriver,
};
use captive_portal::{admin, config::AppConfig, db, metrics::Metrics, AppState};
use std::{env, net::SocketAddr, net::TcpStream, process, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

/// Résout un réglage de constructeur : la valeur en base (page Constructeur,
/// chiffrée au repos) est prioritaire ; sinon la variable d'environnement est
/// utilisée et persistée chiffrée en base.
async fn resolve_credential(
    pool: &DbPool,
    key: &str,
    env_var: &str,
    env_value: Option<&String>,
    master_key: &[u8; 32],
) -> Option<String> {
    if let Some(db_value) = db::get_setting_decrypted(pool, key, master_key).await {
        if let Some(env) = env_value {
            if env != &db_value {
                warn!(
                    setting = key,
                    "Valeur en base prioritaire sur {env_var} (page Constructeur)"
                );
            }
        }
        return Some(db_value);
    }
    if let Some(value) = env_value {
        if let Err(e) = db::set_setting_encrypted(pool, key, value, master_key).await {
            error!(setting = key, error = %e, "Échec du chiffrement du réglage en base");
        }
        return Some(value.clone());
    }
    info!(
        setting = key,
        env_var, "Réglage de constructeur non configuré"
    );
    None
}

/// Vérifie /healthz sur le serveur admin en TLS (certificat auto-signé
/// accepté : connexion interne de l'image sur elle-même).
fn healthz_over_tls(addr: &str) -> bool {
    use std::io::{Read, Write};
    use tokio_rustls::rustls;
    (|| -> std::io::Result<bool> {
        let tcp = TcpStream::connect_timeout(
            &addr.parse().map_err(std::io::Error::other)?,
            Duration::from_secs(2),
        )?;
        tcp.set_read_timeout(Some(Duration::from_secs(2)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(2)))?;
        let server_name = rustls::pki_types::ServerName::try_from("localhost".to_string())
            .map_err(std::io::Error::other)?;
        let conn = {
            #[allow(deprecated)]
            let client_cfg = captive_portal::tls::insecure_client_config();
            rustls::ClientConnection::new(Arc::new(client_cfg), server_name)
                .map_err(std::io::Error::other)?
        };
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
        let mut body = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    body.extend_from_slice(&buf[..n]);
                    if body.len() > 4096 {
                        break;
                    }
                }
            }
        }
        let status = String::from_utf8_lossy(&body);
        Ok(status.starts_with("HTTP/1.0 200") || status.starts_with("HTTP/1.1 200"))
    })()
    .unwrap_or(false)
}

#[tokio::main]
async fn main() -> Result<()> {
    // Mode healthcheck natif pour image FROM scratch : le portail doit accepter
    // des connexions et /healthz (admin) doit répondre 200 (base joignable).
    if env::args().nth(1).as_deref() == Some("healthcheck") {
        let portal = env::var("PORTAL_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
        let admin = env::var("ADMIN_LISTEN").unwrap_or_else(|_| "127.0.0.1:8081".into());
        let portal_addr = portal.replace("0.0.0.0", "127.0.0.1");
        if TcpStream::connect_timeout(&portal_addr.parse()?, Duration::from_secs(2)).is_err() {
            process::exit(1);
        }
        let admin_addr = admin.replace("0.0.0.0", "127.0.0.1");
        let Ok(mut stream) =
            TcpStream::connect_timeout(&admin_addr.parse()?, Duration::from_secs(2))
        else {
            process::exit(1);
        };
        use std::io::{Read, Write};
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let admin_tls = env::var("ADMIN_TLS_CERT").is_ok() && env::var("ADMIN_TLS_KEY").is_ok();
        let ok = if admin_tls {
            healthz_over_tls(&admin_addr)
        } else {
            (|| -> std::io::Result<bool> {
                stream.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
                let mut buf = [0u8; 128];
                let n = stream.read(&mut buf)?;
                let status = String::from_utf8_lossy(&buf[..n]);
                Ok(status.starts_with("HTTP/1.0 200") || status.starts_with("HTTP/1.1 200"))
            })()
            .unwrap_or(false)
        };
        process::exit(if ok { 0 } else { 1 });
    }

    tracing_subscriber::fmt()
        .json()
        .with_env_filter(env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let mut cfg = AppConfig::from_env()?;
    let pool = match cfg.db_backend.as_str() {
        "postgres" => match &cfg.database_url {
            Some(url) => db::init_db_from_url(url).await?,
            None => anyhow::bail!(
                "DB_BACKEND=postgres exige DATABASE_URL (postgresql://…). Exemple : postgresql://portail:motdepasse@localhost:5432/portail"
            ),
        },
        _ => db::init_db(&cfg.db_path).await?,
    };
    admin::ensure_bootstrap_admin(&pool, &cfg.admin_user, &cfg.admin_password).await?;
    db::spawn_gdpr_purge_task(
        pool.clone(),
        cfg.gdpr_retention_extra_sec,
        cfg.audit_retention_sec,
    );

    if cfg.unifi_insecure_tls {
        warn!("UNIFI_INSECURE_TLS activé : le certificat TLS du contrôleur n'est pas validé. À réserver aux environnements de test.");
    }
    if cfg.allowed_redirect_hosts.is_empty() {
        info!("ALLOWED_REDIRECT_HOSTS non défini : les redirections externes après connexion seront ignorées");
    }

    let unifi_url = resolve_credential(
        &pool,
        "unifi_url",
        "UNIFI_URL",
        cfg.unifi_url.as_ref(),
        &cfg.master_key,
    )
    .await;
    let unifi_user = resolve_credential(
        &pool,
        "unifi_user",
        "UNIFI_USER",
        cfg.unifi_user.as_ref(),
        &cfg.master_key,
    )
    .await;
    let unifi_pass = resolve_credential(
        &pool,
        "unifi_pass",
        "UNIFI_PASS",
        cfg.unifi_pass.as_ref(),
        &cfg.master_key,
    )
    .await;

    cfg.unifi_url = unifi_url.clone();
    cfg.unifi_user = unifi_user.clone();
    cfg.unifi_pass = unifi_pass.clone();
    cfg.omada_url = resolve_credential(
        &pool,
        "omada_url",
        "OMADA_URL",
        cfg.omada_url.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.omada_controller_id = resolve_credential(
        &pool,
        "omada_controller_id",
        "OMADA_CONTROLLER_ID",
        cfg.omada_controller_id.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.omada_operator_name = resolve_credential(
        &pool,
        "omada_operator_name",
        "OMADA_OPERATOR_NAME",
        cfg.omada_operator_name.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.omada_operator_password = resolve_credential(
        &pool,
        "omada_operator_password",
        "OMADA_OPERATOR_PASSWORD",
        cfg.omada_operator_password.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.meraki_api_key = resolve_credential(
        &pool,
        "meraki_api_key",
        "MERAKI_API_KEY",
        cfg.meraki_api_key.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.meraki_network_id = resolve_credential(
        &pool,
        "meraki_network_id",
        "MERAKI_NETWORK_ID",
        cfg.meraki_network_id.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.meraki_base_url = resolve_credential(
        &pool,
        "meraki_base_url",
        "MERAKI_BASE_URL",
        cfg.meraki_base_url.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.mist_api_secret = resolve_credential(
        &pool,
        "mist_api_secret",
        "MIST_API_SECRET",
        cfg.mist_api_secret.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.mist_wlan_id = resolve_credential(
        &pool,
        "mist_wlan_id",
        "MIST_WLAN_ID",
        cfg.mist_wlan_id.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.mist_portal_url = resolve_credential(
        &pool,
        "mist_portal_url",
        "MIST_PORTAL_URL",
        cfg.mist_portal_url.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.aruba_auth_url = resolve_credential(
        &pool,
        "aruba_auth_url",
        "ARUBA_AUTH_URL",
        cfg.aruba_auth_url.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.radius_secret = resolve_credential(
        &pool,
        "radius_secret",
        "RADIUS_SECRET",
        cfg.radius_secret.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.huawei_ac_endpoint = resolve_credential(
        &pool,
        "huawei_ac_endpoint",
        "HUAWEI_AC_ENDPOINT",
        cfg.huawei_ac_endpoint.as_ref(),
        &cfg.master_key,
    )
    .await;
    cfg.huawei_secret = resolve_credential(
        &pool,
        "huawei_secret",
        "HUAWEI_SECRET",
        cfg.huawei_secret.as_ref(),
        &cfg.master_key,
    )
    .await;

    for (field, key) in [
        ("unifi_is_os", "unifi_is_os"),
        ("unifi_insecure_tls", "unifi_insecure_tls"),
        ("omada_insecure_tls", "omada_insecure_tls"),
    ] {
        if let Some(v) = db::get_setting(&pool, key).await {
            let parsed = match v.as_str() {
                "true" => true,
                "false" => false,
                _ => continue,
            };
            match field {
                "unifi_is_os" => cfg.unifi_is_os = parsed,
                "unifi_insecure_tls" => cfg.unifi_insecure_tls = parsed,
                "omada_insecure_tls" => cfg.omada_insecure_tls = parsed,
                _ => {}
            }
        }
    }
    if let Some(v) = db::get_setting(&pool, "meraki_ssid_number").await {
        if let Ok(n) = v.parse::<u8>() {
            cfg.meraki_ssid_number = Some(n);
        }
    }
    if let Some(l) = db::get_setting(&pool, "radius_listen").await {
        if !l.is_empty() {
            cfg.radius_listen = l;
        }
    }
    if let Some(d) = db::get_setting(&pool, "driver").await {
        if !d.is_empty() {
            if env::var("DRIVER").ok().filter(|s| !s.is_empty()).is_some() {
                warn!("Réglage « driver » en base prioritaire sur DRIVER (page Constructeur)");
            }
            cfg.driver = d;
        }
    }

    let driver: Option<Arc<dyn CaptiveDriver>> = match cfg.driver.as_str() {
        "unifi" => match (&unifi_url, &unifi_user, &unifi_pass) {
            (Some(url), Some(user), Some(pass)) => {
                info!(unifi_url = %url, "Driver UniFi activé");
                Some(Arc::new(UnifiDriver::new(
                    url.clone(),
                    user.clone(),
                    pass.clone(),
                    cfg.unifi_is_os,
                    cfg.unifi_insecure_tls,
                )))
            }
            _ => {
                info!("Identifiants UniFi incomplets : démarrage en mode DRY-RUN");
                None
            }
        },
        "omada" => {
            let (Some(url), Some(id), Some(name), Some(pass)) = (
                cfg.omada_url.clone(),
                cfg.omada_controller_id.clone(),
                cfg.omada_operator_name.clone(),
                cfg.omada_operator_password.clone(),
            ) else {
                anyhow::bail!(
                    "DRIVER=omada exige OMADA_URL, OMADA_CONTROLLER_ID, OMADA_OPERATOR_NAME et OMADA_OPERATOR_PASSWORD"
                );
            };
            if cfg.omada_insecure_tls {
                warn!("OMADA_INSECURE_TLS activé : le certificat TLS du contrôleur n'est pas validé. À réserver aux environnements de test.");
            }
            info!(omada_url = %url, "Driver TP-Link Omada activé");
            Some(Arc::new(OmadaDriver::new(
                url,
                id,
                name,
                pass,
                cfg.omada_insecure_tls,
            )))
        }
        "meraki" => {
            let (Some(api_key), Some(network_id)) =
                (cfg.meraki_api_key.clone(), cfg.meraki_network_id.clone())
            else {
                anyhow::bail!("DRIVER=meraki exige MERAKI_API_KEY et MERAKI_NETWORK_ID");
            };
            let ssid_number = cfg.meraki_ssid_number.ok_or_else(|| {
                anyhow::anyhow!("DRIVER=meraki exige MERAKI_SSID_NUMBER (0 à 14)")
            })?;
            if ssid_number > 14 {
                anyhow::bail!("MERAKI_SSID_NUMBER doit être compris entre 0 et 14");
            }
            let base_url = cfg
                .meraki_base_url
                .clone()
                .unwrap_or_else(|| "https://api.meraki.com/api/v1".into());
            info!(network = %network_id, ssid = ssid_number, "Driver Cisco Meraki activé");
            Some(Arc::new(MerakiDriver::new(
                base_url,
                api_key,
                network_id,
                ssid_number,
            )))
        }
        "mist" => {
            let (Some(api_secret), Some(wlan_id)) =
                (cfg.mist_api_secret.clone(), cfg.mist_wlan_id.clone())
            else {
                anyhow::bail!("DRIVER=mist exige MIST_API_SECRET et MIST_WLAN_ID");
            };
            let portal_url = cfg
                .mist_portal_url
                .clone()
                .unwrap_or_else(|| "https://portal.mist.com".into());
            info!(wlan = %wlan_id, "Driver HPE Juniper Mist activé");
            Some(Arc::new(MistDriver::new(portal_url, api_secret, wlan_id)))
        }
        "aruba" => {
            if cfg.radius_secret.is_none() {
                anyhow::bail!("DRIVER=aruba exige RADIUS_SECRET (les AP valident la MAC via notre serveur RADIUS intégré)");
            }
            info!("Driver HPE Aruba activé (portail externe + RADIUS intégré)");
            Some(Arc::new(ArubaDriver::new(cfg.aruba_auth_url.clone())))
        }
        "catalyst" => {
            if cfg.radius_secret.is_none() {
                anyhow::bail!("DRIVER=catalyst exige RADIUS_SECRET (le WLC valide la MAC via notre serveur RADIUS intégré)");
            }
            info!("Driver Cisco Catalyst 9800 activé (EWA + RADIUS intégré)");
            Some(Arc::new(CatalystDriver::new()))
        }
        "huawei" => {
            let (Some(ac), Some(secret)) =
                (cfg.huawei_ac_endpoint.clone(), cfg.huawei_secret.clone())
            else {
                anyhow::bail!("DRIVER=huawei exige HUAWEI_AC_ENDPOINT (ip:port) et HUAWEI_SECRET");
            };
            if cfg.radius_secret.is_none() {
                anyhow::bail!("DRIVER=huawei exige RADIUS_SECRET (l'AC valide la MAC via notre serveur RADIUS intégré)");
            }
            info!(ac = %ac, "Driver Huawei activé (Portal V2 + RADIUS intégré)");
            Some(Arc::new(HuaweiDriver::new(ac, secret)))
        }
        "none" => {
            info!("DRIVER=none : démarrage en mode DRY-RUN");
            None
        }
        other => {
            anyhow::bail!(
                "DRIVER invalide : '{other}' (attendu : unifi, omada, meraki, mist, aruba, catalyst, huawei ou none)"
            )
        }
    };

    if let Some(secret) = &cfg.radius_secret {
        let listen = cfg.radius_listen.clone();
        let pool_radius = pool.clone();
        let secret = secret.clone();
        info!(%listen, "Serveur RADIUS intégré au démarrage");
        tokio::spawn(async move {
            if let Err(e) = captive_portal::radius::run(listen, secret, pool_radius).await {
                error!(error = %e, "Serveur RADIUS arrêté sur erreur");
            }
        });
    }

    let driver_health = Arc::new(std::sync::Mutex::new(
        captive_portal::notify::DriverHealth::default(),
    ));
    if let Some(drv) = &driver {
        captive_portal::notify::spawn_driver_retry_task(
            pool.clone(),
            drv.clone(),
            driver_health.clone(),
            cfg.webhook_url.clone(),
            cfg.webhook_token.clone(),
        );
        info!("File de reprise des autorisations activée");
    }

    let syslog = captive_portal::audit::SyslogConfig::from_env();
    if let Some(sl) = &syslog {
        info!(
            host = %sl.host,
            proto = if sl.proto == captive_portal::audit::SyslogProto::Tcp { "tcp" } else { "udp" },
            format = if sl.format == captive_portal::audit::SyslogFormat::Rfc5424 { "rfc5424" } else { "rfc3164" },
            tls = sl.tls,
            "Export syslog configuré"
        );
    }

    let state = Arc::new(AppState {
        pool,
        config: cfg.clone(),
        driver,
        driver_health,
        syslog,
        metrics: Metrics::default(),
    });

    let portal_app = captive_portal::portal::router(state.clone());
    let admin_app = admin::router(state);

    let portal_tls = match (&cfg.portal_tls_cert, &cfg.portal_tls_key) {
        (Some(cert), Some(key)) => {
            let sc = captive_portal::tls::server_config(cert, key)?;
            info!(cert = %cert, "TLS natif activé sur le portail");
            Some(Arc::new(sc))
        }
        _ => None,
    };
    let admin_tls = match (&cfg.admin_tls_cert, &cfg.admin_tls_key) {
        (Some(cert), Some(key)) => {
            let sc = captive_portal::tls::server_config(cert, key)?;
            info!(cert = %cert, "TLS natif activé sur l'admin");
            Some(Arc::new(sc))
        }
        _ => None,
    };

    let portal_task = match &portal_tls {
        Some(sc) => {
            let listener =
                captive_portal::tls::TlsListener::bind(&cfg.portal_listen, sc.clone()).await?;
            tokio::spawn(async move {
                axum::serve(
                    listener.tap_io(|_| {}),
                    portal_app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
            })
        }
        None => {
            let listener = TcpListener::bind(&cfg.portal_listen).await?;
            tokio::spawn(async move {
                axum::serve(
                    listener,
                    portal_app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
            })
        }
    };
    let admin_task = match &admin_tls {
        Some(sc) => {
            let listener =
                captive_portal::tls::TlsListener::bind(&cfg.admin_listen, sc.clone()).await?;
            tokio::spawn(async move {
                axum::serve(
                    listener.tap_io(|_| {}),
                    admin_app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
            })
        }
        None => {
            let listener = TcpListener::bind(&cfg.admin_listen).await?;
            tokio::spawn(async move {
                axum::serve(
                    listener,
                    admin_app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
            })
        }
    };

    info!(portal = %cfg.portal_listen, admin = %cfg.admin_listen, "Serveurs démarrés");

    let (portal_res, admin_res) = tokio::join!(portal_task, admin_task);
    portal_res.context("Tâche portail interrompue")??;
    admin_res.context("Tâche admin interrompue")??;

    Ok(())
}
