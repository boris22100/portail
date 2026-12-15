pub mod admin;
pub mod audit;
pub mod config;
pub mod crypto;
pub mod db;
pub mod drivers;
pub mod metrics;
pub mod portal;
pub mod ratelimit;

use sqlx::SqlitePool;
use std::sync::Arc;

pub struct AppState {
    pub pool: SqlitePool,
    pub config: config::AppConfig,
    pub driver: Option<Arc<dyn drivers::CaptiveDriver>>,
    pub admin_sessions: admin::SessionStore,
    pub admin_limiter: ratelimit::RateLimiter,
    pub portal_limiter: ratelimit::RateLimiter,
    pub metrics: metrics::Metrics,
}
