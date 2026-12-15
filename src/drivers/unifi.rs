use crate::drivers::{AuthGrant, CaptiveDriver, GuestRequest};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use reqwest::Client;
use serde_json::json;

pub struct UnifiDriver {
    base_url: String,
    username: String,
    password: String,
    is_unifi_os: bool,
    insecure_tls: bool,
}

impl UnifiDriver {
    pub fn new(
        base_url: String,
        username: String,
        password: String,
        is_unifi_os: bool,
        insecure_tls: bool,
    ) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            username,
            password,
            is_unifi_os,
            insecure_tls,
        }
    }

    async fn login(&self) -> Result<(Client, Option<String>)> {
        let client = Client::builder()
            .cookie_store(true)
            .danger_accept_invalid_certs(self.insecure_tls)
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(15))
            .build()?;

        let login_url = if self.is_unifi_os {
            format!("{}/api/auth/login", self.base_url)
        } else {
            format!("{}/api/login", self.base_url)
        };

        let resp = client
            .post(&login_url)
            .json(&json!({
                "username": self.username,
                "password": self.password
            }))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow!(
                "Échec authentification UniFi: HTTP {}",
                resp.status()
            ));
        }

        let csrf = resp
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .map(String::from);

        Ok((client, csrf))
    }

    fn stamgr_url(&self, site: &str) -> String {
        if self.is_unifi_os {
            format!("{}/proxy/network/api/s/{}/cmd/stamgr", self.base_url, site)
        } else {
            format!("{}/api/s/{}/cmd/stamgr", self.base_url, site)
        }
    }
}

#[async_trait]
impl CaptiveDriver for UnifiDriver {
    async fn authorize(&self, req: &GuestRequest, grant: &AuthGrant) -> Result<()> {
        let (client, csrf) = self.login().await?;
        let mut payload = json!({
            "cmd": "authorize-guest",
            "mac": req.client_mac.to_lowercase(),
            "minutes": grant.duration_minutes,
        });

        if let Some(ap) = &req.ap_mac {
            payload["ap_mac"] = json!(ap.to_lowercase());
        }
        if let Some(up) = grant.up_kbps {
            payload["up"] = json!(up);
        }
        if let Some(down) = grant.down_kbps {
            payload["down"] = json!(down);
        }
        if let Some(mb) = grant.quota_mb {
            payload["bytes"] = json!(mb);
        }

        let mut builder = client.post(self.stamgr_url(&req.site)).json(&payload);
        if let Some(token) = csrf {
            builder = builder.header("x-csrf-token", token);
        }

        let resp = builder.send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!(
                "UniFi authorize-guest refusé: HTTP {}",
                resp.status()
            ));
        }
        Ok(())
    }

    async fn revoke(&self, client_mac: &str, site: &str) -> Result<()> {
        let (client, csrf) = self.login().await?;
        let mut builder = client.post(self.stamgr_url(site)).json(&json!({
            "cmd": "unauthorize-guest",
            "mac": client_mac.to_lowercase()
        }));
        if let Some(token) = csrf {
            builder = builder.header("x-csrf-token", token);
        }
        let resp = builder.send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!(
                "UniFi unauthorize-guest refusé: HTTP {}",
                resp.status()
            ));
        }
        Ok(())
    }
}
