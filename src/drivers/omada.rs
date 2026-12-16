use crate::drivers::{AuthGrant, CaptiveDriver, GuestRequest};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use reqwest::Client;
use serde_json::json;

/// Driver TP-Link Omada (Controller v5.0.15+ / v6.2.10+) : connexion avec un
/// compte Hotspot Operator puis autorisation via l'API portail externe.
/// Doc : TP-Link FAQ 1314 (v5) et support.omadanetworks.com 132060 (v6).
pub struct OmadaDriver {
    base_url: String,
    controller_id: String,
    operator_name: String,
    operator_password: String,
    insecure_tls: bool,
}

impl OmadaDriver {
    pub fn new(
        base_url: String,
        controller_id: String,
        operator_name: String,
        operator_password: String,
        insecure_tls: bool,
    ) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            controller_id,
            operator_name,
            operator_password,
            insecure_tls,
        }
    }

    async fn client(&self) -> Result<Client> {
        Ok(Client::builder()
            .cookie_store(true)
            .danger_accept_invalid_certs(self.insecure_tls)
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(15))
            .build()?)
    }

    /// Connexion Hotspot Operator : cookie TPOMADA_SESSIONID + token CSRF.
    async fn login(&self) -> Result<(Client, String)> {
        let client = self.client().await?;
        let url = format!(
            "{}/{}/api/v2/hotspot/login",
            self.base_url, self.controller_id
        );
        let resp = client
            .post(&url)
            .json(&json!({
                "name": self.operator_name,
                "password": self.operator_password
            }))
            .send()
            .await?;
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        if !status.is_success() || body["errorCode"].as_i64() != Some(0) {
            return Err(anyhow!(
                "Échec connexion Omada (hotspot/login) : HTTP {}, errorCode={}",
                status,
                body["errorCode"]
            ));
        }
        let token = body["result"]["token"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if token.is_empty() {
            return Err(anyhow!(
                "Omada : token CSRF absent de la réponse de connexion"
            ));
        }
        Ok((client, token))
    }
}

#[async_trait]
impl CaptiveDriver for OmadaDriver {
    async fn authorize(&self, req: &GuestRequest, grant: &AuthGrant) -> Result<()> {
        let (client, token) = self.login().await?;
        let url = format!(
            "{}/{}/api/v2/hotspot/extPortal/auth",
            self.base_url, self.controller_id
        );
        let expire_ms = now_ms() + grant.duration_minutes as i64 * 60_000;
        let mut body = json!({
            "clientMac": req.client_mac,
            "clientIp": req.extras.get("client_ip").cloned().unwrap_or_default(),
            "apMac": req.ap_mac.clone().unwrap_or_default(),
            "ssidName": req.extras.get("ssid_name").cloned().unwrap_or_default(),
            "radioId": req.extras.get("radio_id").cloned().unwrap_or_else(|| "0".into()),
            "time": expire_ms,
            "authType": "4",
            "originUrl": "",
        });
        if let Some(ap) = req.extras.get("gateway_mac") {
            body["gatewayMac"] = json!(ap);
        }
        if let Some(v) = req.extras.get("vid") {
            body["vid"] = json!(v);
        }
        let resp = client
            .post(&url)
            .header("Csrf-Token", &token)
            .json(&body)
            .send()
            .await?;
        let status = resp.status();
        let payload: serde_json::Value = resp.json().await.unwrap_or_default();
        if !status.is_success() || payload["errorCode"].as_i64() != Some(0) {
            return Err(anyhow!(
                "Échec autorisation Omada (extPortal/auth) : HTTP {}, errorCode={}",
                status,
                payload["errorCode"]
            ));
        }
        Ok(())
    }

    /// L'API Hotspot Omada n'expose pas de déconnexion : la révocation passe
    /// par l'interface Omada (les sessions expirent aussi naturellement).
    async fn revoke(&self, _client_mac: &str, _site: &str) -> Result<()> {
        Ok(())
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
