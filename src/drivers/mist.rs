use crate::drivers::{AuthGrant, CaptiveDriver, GuestRequest, Handoff};
use anyhow::Result;
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;

/// Driver HPE Juniper Mist : portail externe signé. L'autorisation passe par
/// le navigateur du client : redirection vers portal.mist.com/authorize avec
/// un JWT HS256 signé avec l'API Secret du WLAN invité.
/// Doc : portal.mist.com/authorize-howto, HPE Mist « External Portal ».
pub struct MistDriver {
    portal_url: String,
    api_secret: String,
    wlan_id: String,
}

impl MistDriver {
    pub fn new(portal_url: String, api_secret: String, wlan_id: String) -> Self {
        Self {
            portal_url: portal_url.trim_end_matches('/').to_string(),
            api_secret,
            wlan_id,
        }
    }

    /// JWT HS256 : {ap_mac, wlan_id, client_mac, minutes, expires, forward,
    /// authorize_only:false} — Mist redirige ensuite vers `forward`.
    pub fn authorize_url(&self, req: &GuestRequest, grant: &AuthGrant, forward: &str) -> String {
        let expires = now_ts() + grant.duration_minutes as i64 * 60;
        let payload = json!({
            "ap_mac": req.ap_mac.clone().unwrap_or_default(),
            "wlan_id": self.wlan_id,
            "client_mac": req.client_mac,
            "minutes": grant.duration_minutes,
            "expires": expires,
            "forward": forward,
            "authorize_only": false,
        });
        let header = base64url(br#"{"alg":"HS256","typ":"JWT"}"#);
        let claims = base64url(payload.to_string().as_bytes());
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.api_secret.as_bytes())
            .expect("clé HMAC de longueur quelconque");
        mac.update(format!("{header}.{claims}").as_bytes());
        let sig = base64url(&mac.finalize().into_bytes());
        format!(
            "{}/authorize?jwt={}.{}.{}",
            self.portal_url, header, claims, sig
        )
    }
}

#[async_trait]
impl CaptiveDriver for MistDriver {
    async fn authorize(&self, _req: &GuestRequest, _grant: &AuthGrant) -> Result<()> {
        Ok(())
    }

    async fn revoke(&self, _client_mac: &str, _site: &str) -> Result<()> {
        Ok(())
    }

    fn handoff(&self, req: &GuestRequest, grant: &AuthGrant) -> Option<Handoff> {
        // `forward` = URL d'origine du client (redirection constructeur),
        // vers laquelle Mist renvoie après autorisation.
        let forward = req
            .extras
            .get("redirect_url")
            .or_else(|| req.extras.get("redirect"))
            .cloned()
            .unwrap_or_default();
        Some(Handoff::Redirect(self.authorize_url(req, grant, &forward)))
    }
}

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn base64url(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_connue() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg==");
        assert_eq!(base64url(b"fo"), "Zm8=");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(b"foob"), "Zm9vYg==");
        assert_eq!(base64url(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64url(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn authorize_url_jwt_trois_segments() {
        let d = MistDriver::new(
            "https://portal.mist.com/".into(),
            "secret-de-test".into(),
            "wlan-123".into(),
        );
        let req = GuestRequest {
            client_mac: "aa:bb:cc:dd:ee:ff".into(),
            ap_mac: Some("11:22:33:44:55:66".into()),
            site: "default".into(),
            extras: Default::default(),
        };
        let grant = AuthGrant {
            duration_minutes: 120,
            up_kbps: None,
            down_kbps: None,
            quota_mb: None,
        };
        let url = d.authorize_url(&req, &grant, "https://exemple.fr");
        assert!(url.starts_with("https://portal.mist.com/authorize?jwt="));
        let jwt = url.split("jwt=").nth(1).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], base64url(br#"{"alg":"HS256","typ":"JWT"}"#));
    }
}
