use crate::drivers::{AuthGrant, CaptiveDriver, GuestRequest, Handoff};
use anyhow::Result;
use async_trait::async_trait;

/// Driver HPE Aruba (Instant AOS-8 / Central AOS-10) : portail externe
/// « External – RADIUS Server ». Après validation du code côté portail, le
/// navigateur du client soumet le formulaire d'authentification de l'AP ;
/// l'AP vérifie ensuite la MAC auprès de notre serveur RADIUS intégré
/// (RADIUS_SECRET / RADIUS_LISTEN), qui accepte les sessions actives.
pub struct ArubaDriver {
    auth_url: String,
}

impl ArubaDriver {
    pub fn new(auth_url: Option<String>) -> Self {
        Self {
            auth_url: auth_url.unwrap_or_else(|| {
                "https://securelogin.arubanetworks.com/auth/index.html/u".into()
            }),
        }
    }
}

#[async_trait]
impl CaptiveDriver for ArubaDriver {
    async fn authorize(&self, _req: &GuestRequest, _grant: &AuthGrant) -> Result<()> {
        Ok(())
    }

    async fn revoke(&self, _client_mac: &str, _site: &str) -> Result<()> {
        Ok(())
    }

    fn handoff(&self, req: &GuestRequest, _grant: &AuthGrant) -> Option<Handoff> {
        Some(Handoff::FormPost {
            url: self.auth_url.clone(),
            fields: vec![
                ("user".into(), req.client_mac.clone()),
                ("password".into(), req.client_mac.clone()),
                ("cmd".into(), "login".into()),
            ],
            label: "Terminer la connexion".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_formpost_champs_mac() {
        let d = ArubaDriver::new(None);
        let req = GuestRequest {
            client_mac: "aa:bb:cc:dd:ee:ff".into(),
            ap_mac: None,
            site: "default".into(),
            extras: Default::default(),
        };
        let grant = AuthGrant {
            duration_minutes: 60,
            up_kbps: None,
            down_kbps: None,
            quota_mb: None,
        };
        match d.handoff(&req, &grant).unwrap() {
            Handoff::FormPost { url, fields, label } => {
                assert_eq!(
                    url,
                    "https://securelogin.arubanetworks.com/auth/index.html/u"
                );
                assert!(fields.contains(&("user".into(), "aa:bb:cc:dd:ee:ff".into())));
                assert!(fields.contains(&("cmd".into(), "login".into())));
                assert!(!label.is_empty());
            }
            _ => panic!("FormPost attendu"),
        }
    }
}
