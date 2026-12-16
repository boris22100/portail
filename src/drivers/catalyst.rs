use crate::drivers::{AuthGrant, CaptiveDriver, GuestRequest, Handoff};
use anyhow::Result;
use async_trait::async_trait;

/// Driver Cisco Catalyst 9800 : External Web Authentication (EWA). Le WLC
/// redirige le client vers le portail avec `switch_url`, `client_mac`,
/// `redirect`… Après validation du code côté portail, le navigateur du client
/// POSTe vers `switch_url` (login.html du WLC) ; le WLC vérifie alors la MAC
/// auprès de notre serveur RADIUS intégré (RADIUS_SECRET / RADIUS_LISTEN),
/// qui accepte les sessions actives.
pub struct CatalystDriver;

impl CatalystDriver {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CatalystDriver {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl CaptiveDriver for CatalystDriver {
    async fn authorize(&self, _req: &GuestRequest, _grant: &AuthGrant) -> Result<()> {
        Ok(())
    }

    async fn revoke(&self, _client_mac: &str, _site: &str) -> Result<()> {
        Ok(())
    }

    fn handoff(&self, req: &GuestRequest, _grant: &AuthGrant) -> Option<Handoff> {
        let switch_url = req.extras.get("switch_url")?;
        if !switch_url.starts_with("https://") && !switch_url.starts_with("http://") {
            return None;
        }
        let mut fields = vec![
            ("buttonClicked".to_string(), "4".to_string()),
            ("err_flag".to_string(), "0".to_string()),
            ("username".to_string(), req.client_mac.clone()),
            ("password".to_string(), req.client_mac.clone()),
        ];
        if let Some(redirect) = req.extras.get("redirect") {
            fields.push(("redirectUrl".to_string(), redirect.clone()));
        }
        Some(Handoff::FormPost {
            url: switch_url.clone(),
            fields,
            label: "Terminer la connexion".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::AuthGrant;

    fn req(extras: Vec<(&str, &str)>) -> GuestRequest {
        GuestRequest {
            client_mac: "aa:bb:cc:dd:ee:ff".into(),
            ap_mac: None,
            site: "default".into(),
            extras: extras
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }

    fn grant() -> AuthGrant {
        AuthGrant {
            duration_minutes: 60,
            up_kbps: None,
            down_kbps: None,
            quota_mb: None,
        }
    }

    #[test]
    fn handoff_sans_switch_url_vide() {
        assert!(CatalystDriver::new()
            .handoff(&req(vec![]), &grant())
            .is_none());
    }

    #[test]
    fn handoff_avec_switch_url() {
        let h = CatalystDriver::new()
            .handoff(
                &req(vec![("switch_url", "https://wlc.local/login.html")]),
                &grant(),
            )
            .unwrap();
        match h {
            Handoff::FormPost { url, fields, .. } => {
                assert_eq!(url, "https://wlc.local/login.html");
                assert!(fields.contains(&("buttonClicked".into(), "4".into())));
                assert!(fields.contains(&("username".into(), "aa:bb:cc:dd:ee:ff".into())));
            }
            _ => panic!("FormPost attendu"),
        }
    }
}
