mod admin;
mod audit;
mod config;
mod crypto;
mod db;
mod drivers;
mod portal;
mod ratelimit;

use anyhow::Result;
use config::AppConfig;
use drivers::{unifi::UnifiDriver, CaptiveDriver};
use ratelimit::RateLimiter;
use sqlx::SqlitePool;
use std::{env, net::SocketAddr, net::TcpStream, process, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tracing::{info, warn};

pub struct AppState {
    pub pool: SqlitePool,
    pub config: AppConfig,
    pub driver: Option<Arc<dyn CaptiveDriver>>,
    pub admin_sessions: admin::SessionStore,
    pub admin_limiter: RateLimiter,
    pub portal_limiter: RateLimiter,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Mode healthcheck natif pour image FROM scratch
    if env::args().nth(1).as_deref() == Some("healthcheck") {
        let addr = env::var("PORTAL_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into());
        let check_addr = addr.replace("0.0.0.0", "127.0.0.1");
        if TcpStream::connect_timeout(&check_addr.parse()?, Duration::from_secs(2)).is_ok() {
            process::exit(0);
        }
        process::exit(1);
    }

    tracing_subscriber::fmt()
        .json()
        .with_env_filter(env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let cfg = AppConfig::from_env()?;
    let pool = db::init_db(&cfg.db_path).await?;
    db::spawn_gdpr_purge_task(pool.clone(), cfg.gdpr_retention_extra_sec);

    let driver: Option<Arc<dyn CaptiveDriver>> = match (&cfg.unifi_url, &cfg.unifi_user, &cfg.unifi_pass) {
        (Some(url), Some(user), Some(pass)) => {
            info!(unifi_url = %url, "Driver UniFi activé");
            if cfg.unifi_insecure_tls {
                warn!("UNIFI_INSECURE_TLS activé : le certificat TLS du contrôleur n'est pas validé. À réserver aux environnements de test.");
            }
            if cfg.allowed_redirect_hosts.is_empty() {
                info!("ALLOWED_REDIRECT_HOSTS non défini : les redirections externes après connexion seront ignorées");
            }
            Some(Arc::new(UnifiDriver::new(
                url.clone(),
                user.clone(),
                pass.clone(),
                cfg.unifi_is_os,
                cfg.unifi_insecure_tls,
            )))
        }
        _ => {
            info!("UNIFI_URL non défini : démarrage en mode DRY-RUN");
            None
        }
    };

    let state = Arc::new(AppState {
        pool,
        config: cfg.clone(),
        driver,
        admin_sessions: admin::SessionStore::default(),
        admin_limiter: RateLimiter::new(10, Duration::from_secs(60)),
        portal_limiter: RateLimiter::new(10, Duration::from_secs(60)),
    });

    let portal_app = portal::router(state.clone());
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
