pub mod admin;
pub mod audit;
pub mod config;
pub mod crypto;
pub mod db;
pub mod drivers;
pub mod i18n;
pub mod metrics;
pub mod notify;
pub mod portal;
pub mod radius;
pub mod ratelimit;
pub mod tls;

use std::sync::Arc;

pub struct AppState {
    pub pool: db::DbPool,
    pub config: config::AppConfig,
    pub driver: Option<Arc<dyn drivers::CaptiveDriver>>,
    pub driver_health: Arc<std::sync::Mutex<notify::DriverHealth>>,
    pub syslog: Option<audit::SyslogConfig>,
    pub metrics: metrics::Metrics,
}
