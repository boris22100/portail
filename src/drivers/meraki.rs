use crate::drivers::{AuthGrant, CaptiveDriver, GuestRequest};
use anyhow::{anyhow, Result};
use async_trait::async_trait;
use reqwest::Client;
use serde_json::json;

/// Driver Cisco Meraki : Dashboard API v1, autorisation splash programmatique.
/// PUT /networks/{networkId}/clients/{clientId}/splashAuthorizationStatus
/// (le SSID doit avoir un splash de type click-through).
pub struct MerakiDriver {
    base_url: String,
    api_key: String,
    network_id: String,
    ssid_number: u8,
}

impl MerakiDriver {
    pub fn new(base_url: String, api_key: String, network_id: String, ssid_number: u8) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
            network_id,
            ssid_number,
        }
    }

    fn client(&self) -> Result<Client> {
        Ok(Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(20))
            .build()?)
    }

    fn status_body(&self, grant: &AuthGrant, authorized: bool) -> serde_json::Value {
        let ssid = self.ssid_number.to_string();
        let ssids = if authorized {
            json!({ &ssid: {
                "isAuthorized": true,
                "expiresAt": meraki_utc(now_ts() + grant.duration_minutes as i64 * 60),
            }})
        } else {
            json!({ &ssid: { "isAuthorized": false } })
        };
        json!({ "ssids": ssids })
    }
}

#[async_trait]
impl CaptiveDriver for MerakiDriver {
    async fn authorize(&self, req: &GuestRequest, grant: &AuthGrant) -> Result<()> {
        let client = self.client()?;
        let url = format!(
            "{}/networks/{}/clients/{}/splashAuthorizationStatus",
            self.base_url, self.network_id, req.client_mac
        );
        let resp = client
            .put(&url)
            .header("X-Cisco-Meraki-API-Key", &self.api_key)
            .json(&self.status_body(grant, true))
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "Échec autorisation Meraki (splashAuthorizationStatus) : HTTP {} — {}",
                status,
                truncate(&text, 200)
            ));
        }
        Ok(())
    }

    async fn revoke(&self, client_mac: &str, _site: &str) -> Result<()> {
        let client = self.client()?;
        let url = format!(
            "{}/networks/{}/clients/{}/splashAuthorizationStatus",
            self.base_url, self.network_id, client_mac
        );
        let grant = AuthGrant {
            duration_minutes: 0,
            up_kbps: None,
            down_kbps: None,
            quota_mb: None,
        };
        let resp = client
            .put(&url)
            .header("X-Cisco-Meraki-API-Key", &self.api_key)
            .json(&self.status_body(&grant, false))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("Échec révocation Meraki : HTTP {}", resp.status()));
        }
        Ok(())
    }
}

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn truncate(s: &str, max: usize) -> &str {
    match s.char_indices().nth(max) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// Format Meraki : « 2026-12-16 12:00:00 UTC » (algorithme jours → date civile).
pub fn meraki_utc(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Conversion jours depuis l'époque → (année, mois, jour) — Hinnant 2017.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meraki_utc_connue() {
        // 1735689600 = 2025-01-01 00:00:00 UTC
        assert_eq!(meraki_utc(1_735_689_600), "2025-01-01 00:00:00 UTC");
        // Bissextile : 2024-02-29 12:34:56 UTC = 1709210096
        assert_eq!(meraki_utc(1_709_210_096), "2024-02-29 12:34:56 UTC");
    }

    #[test]
    fn civil_from_days_epoch() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }
}
