pub mod unifi;

use async_trait::async_trait;

pub struct GuestRequest {
    pub client_mac: String,
    pub ap_mac: Option<String>,
    pub site: String,
}

pub struct AuthGrant {
    pub duration_minutes: u32,
    pub up_kbps: Option<u32>,
    pub down_kbps: Option<u32>,
    pub quota_mb: Option<u32>,
}

#[async_trait]
pub trait CaptiveDriver: Send + Sync {
    async fn authorize(&self, req: &GuestRequest, grant: &AuthGrant) -> anyhow::Result<()>;
    #[allow(dead_code)]
    async fn revoke(&self, client_mac: &str, site: &str) -> anyhow::Result<()>;
}
