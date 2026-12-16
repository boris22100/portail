pub mod aruba;
pub mod catalyst;
pub mod huawei;
pub mod meraki;
pub mod mist;
pub mod omada;
pub mod unifi;

use async_trait::async_trait;

pub struct GuestRequest {
    pub client_mac: String,
    pub ap_mac: Option<String>,
    pub site: String,
    /// Paramètres constructeur supplémentaires (clientIp, ssidName, radioId,
    /// switch_url, wlan_id…), collectés sur la redirection du contrôleur.
    pub extras: std::collections::HashMap<String, String>,
}

pub struct AuthGrant {
    pub duration_minutes: u32,
    pub up_kbps: Option<u32>,
    pub down_kbps: Option<u32>,
    pub quota_mb: Option<u32>,
}

/// Autorisation qui se joue dans le navigateur du client plutôt que par un
/// appel serveur à serveur (Mist, Catalyst 9800, Aruba Instant).
#[derive(Clone, Debug)]
pub enum Handoff {
    /// Redirection 302 du client vers l'URL d'autorisation du constructeur.
    Redirect(String),
    /// Formulaire que le navigateur du client soumet au contrôleur/NAS
    /// (bouton unique, sans JavaScript, compatible CSP stricte ; le portail
    /// adapte `form-action` à l'hôte cible et fournit le libellé localisé).
    FormPost {
        url: String,
        fields: Vec<(String, String)>,
    },
}

#[async_trait]
pub trait CaptiveDriver: Send + Sync {
    async fn authorize(&self, req: &GuestRequest, grant: &AuthGrant) -> anyhow::Result<()>;

    async fn revoke(&self, client_mac: &str, site: &str) -> anyhow::Result<()>;

    /// Handoff navigateur à faire effectuer au client après une autorisation
    /// réussie (aucun par défaut : les drivers appelés depuis le serveur
    /// n'en ont pas besoin).
    fn handoff(&self, _req: &GuestRequest, _grant: &AuthGrant) -> Option<Handoff> {
        None
    }
}
