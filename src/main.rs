use crate::db::DbPool;
use anyhow::Result;
use captive_portal::drivers::{unifi::UnifiDriver, CaptiveDriver};
use captive_portal::{admin, config::AppConfig, db, metrics::Metrics, AppState};
use std::{env, net::SocketAddr, net::TcpStream, process, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

/// Résout un identifiant UniFi : la variable d'environnement est prioritaire et
/// persistée chiffrée en base ; sinon lecture déchiffrée depuis la base.
async fn resolve_credential(
    pool: &DbPool,
    key: &str,
    env_var: &str,
    env_value: Option<&String>,
    master_key: &[u8; 32],
) -> Option<String> {
    if let Some(value) = env_value {
        if let Err(e) = db::set_setting_encrypted(pool, key, value, master_key).await {
            error!(setting = key, error = %e, "Échec du chiffrement de l'identifiant en base");
        }
        return Some(value.clone());
    }
    match db::get_setting_decrypted(pool, key, master_key).await {
        Some(value) => {
            info!(
                setting = key,
                "Identifiant UniFi lu depuis la base (chiffré au repos)"
            );
            Some(value)
        }
        None => {
            info!(setting = key, env_var, "Identifiant UniFi non configuré");
            None
        }
    }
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
        let ok = (|| -> std::io::Result<bool> {
            stream.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
            let mut buf = [0u8; 128];
            let n = stream.read(&mut buf)?;
            let status = String::from_utf8_lossy(&buf[..n]);
            Ok(status.starts_with("HTTP/1.0 200") || status.starts_with("HTTP/1.1 200"))
        })()
        .unwrap_or(false);
        process::exit(if ok { 0 } else { 1 });
    }

    tracing_subscriber::fmt()
        .json()
        .with_env_filter(env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let cfg = AppConfig::from_env()?;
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

    let driver: Option<Arc<dyn CaptiveDriver>> = match (&unifi_url, &unifi_user, &unifi_pass) {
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
    };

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
        info!("File de reprise des autorisations activée (contrôleur UniFi)");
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

    let portal_listener = TcpListener::bind(&cfg.portal_listen).await?;
    let admin_listener = TcpListener::bind(&cfg.admin_listen).await?;

    info!(portal = %cfg.portal_listen, admin = %cfg.admin_listen, "Serveurs démarrés");

    tokio::try_join!(
        axum::serve(
            portal_listener,
            portal_app.into_make_service_with_connect_info::<SocketAddr>(),
        ),
        axum::serve(
            admin_listener,
            admin_app.into_make_service_with_connect_info::<SocketAddr>(),
        ),
    )?;

    Ok(())
}
