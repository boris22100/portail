use crate::drivers::{AuthGrant, CaptiveDriver, GuestRequest};
use anyhow::{anyhow, Result};

/// Attributs Portal V2 : liste (type, valeur).
pub type PortalAttrs = Vec<(u8, Vec<u8>)>;
use async_trait::async_trait;
use md5::{Digest, Md5};
use std::net::UdpSocket;
use std::time::Duration;

/// Driver Huawei (AC / AirEngine) : protocole Portal V2 (UDP, le portail est
/// client de l'AC). Séquence : REQ_CHALLENGE → ACK_CHALLENGE (challenge) →
/// REQ_AUTH (PAP) → ACK_AUTH (errorcode 0) → AFF_ACK_AUTH. L'AC valide ensuite
/// l'utilisateur (MAC) auprès de son AAA — pointez son RADIUS sur notre
/// serveur RADIUS intégré (RADIUS_SECRET / RADIUS_LISTEN).
pub struct HuaweiDriver {
    ac_endpoint: String,
    /// Clé partagée configurée côté AC pour Portal V2 (réservée aux futures
    /// variantes CHAP du protocole ; PAP n'en a pas besoin).
    #[allow(dead_code)]
    secret: String,
}

impl HuaweiDriver {
    pub fn new(ac_endpoint: String, secret: String) -> Self {
        Self {
            ac_endpoint,
            secret,
        }
    }

    pub fn challenge_packet(&self, seq: u32, ac_ip: [u8; 4]) -> Vec<u8> {
        let attrs = attrs(&[(ATTR_AC_IP, &ac_ip)]);
        build_packet(TYPE_REQ_CHALLENGE, seq, 0, &attrs)
    }

    pub fn auth_packet(
        &self,
        seq: u32,
        ac_ip: [u8; 4],
        username: &str,
        password: &str,
        challenge: &[u8],
    ) -> Vec<u8> {
        let mut list: Vec<(u8, Vec<u8>)> = vec![
            (ATTR_USERNAME, username.as_bytes().to_vec()),
            (ATTR_PASSWORD, password.as_bytes().to_vec()),
        ];
        if !challenge.is_empty() {
            list.push((ATTR_CHALLENGE, challenge.to_vec()));
        }
        list.push((ATTR_AC_IP, ac_ip.to_vec()));
        let attrs = attrs_packed(&list);
        build_packet(TYPE_REQ_AUTH, seq, 0, &attrs)
    }

    pub fn logout_packet(&self, seq: u32, ac_ip: [u8; 4], username: &str) -> Vec<u8> {
        let attrs = attrs_packed(&[
            (ATTR_USERNAME, username.as_bytes().to_vec()),
            (ATTR_AC_IP, ac_ip.to_vec()),
        ]);
        build_packet(TYPE_REQ_LOGOUT, seq, 0, &attrs)
    }

    /// Échange UDP bloquant (std::net) : exécuté hors du runtime async via
    /// `spawn_blocking` pour ne pas bloquer les workers tokio (3 essais,
    /// timeout 3 s chacun).
    async fn exchange(&self, send: Vec<u8>, expect_types: Vec<u8>) -> Result<(u8, PortalAttrs)> {
        let endpoint = self.ac_endpoint.clone();
        tokio::task::spawn_blocking(move || Self::exchange_sync(&endpoint, &send, &expect_types))
            .await?
    }

    fn exchange_sync(
        endpoint: &str,
        send: &[u8],
        expect_types: &[u8],
    ) -> Result<(u8, PortalAttrs)> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.connect(endpoint)?;
        socket.send(send)?;
        let mut buf = [0u8; 1024];
        for _ in 0..3 {
            let n = socket.recv(&mut buf)?;
            let (ptype, _seq, errcode, attrs) = parse_packet(&buf[..n])?;
            if expect_types.contains(&ptype) {
                if errcode != 0 && ptype != TYPE_ACK_CHALLENGE {
                    return Err(anyhow!(
                        "Huawei Portal : ACK type {} en erreur (errorcode {})",
                        ptype,
                        errcode
                    ));
                }
                return Ok((ptype, attrs));
            }
        }
        Err(anyhow!(
            "Huawei Portal : pas de réponse de l'AC ({})",
            endpoint
        ))
    }

    async fn portal_authorize(&self, username: &str, password: &str, ac_ip: [u8; 4]) -> Result<()> {
        let seq = next_seq();
        let req = self.challenge_packet(seq, ac_ip);
        let (_, attrs) = self.exchange(req, vec![TYPE_ACK_CHALLENGE]).await?;
        let challenge = attrs
            .iter()
            .find(|(t, _)| *t == ATTR_CHALLENGE)
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let req = self.auth_packet(seq + 1, ac_ip, username, password, &challenge);
        let _ = self.exchange(req, vec![TYPE_ACK_AUTH]).await?;
        Ok(())
    }
}

#[async_trait]
impl CaptiveDriver for HuaweiDriver {
    async fn authorize(&self, req: &GuestRequest, _grant: &AuthGrant) -> Result<()> {
        let ac_ip = parse_ipv4(
            req.extras
                .get("ac_ip")
                .map(String::as_str)
                .unwrap_or(self.ac_endpoint.split(':').next().unwrap_or("")),
        )?;
        let username = req.client_mac.replace(':', "");
        self.portal_authorize(&username, &username, ac_ip).await
    }

    async fn revoke(&self, client_mac: &str, _site: &str) -> Result<()> {
        let ac_ip = parse_ipv4(self.ac_endpoint.split(':').next().unwrap_or(""))?;
        let username = client_mac.replace(':', "");
        let seq = next_seq();
        let req = self.logout_packet(seq, ac_ip, &username);
        let _ = self.exchange(req, vec![TYPE_ACK_LOGOUT]).await?;
        Ok(())
    }
}

pub const TYPE_REQ_CHALLENGE: u8 = 1;
pub const TYPE_ACK_CHALLENGE: u8 = 2;
pub const TYPE_REQ_AUTH: u8 = 3;
pub const TYPE_ACK_AUTH: u8 = 4;
pub const TYPE_REQ_LOGOUT: u8 = 6;
pub const TYPE_ACK_LOGOUT: u8 = 7;

pub const ATTR_USERNAME: u8 = 1;
pub const ATTR_PASSWORD: u8 = 2;
pub const ATTR_CHALLENGE: u8 = 3;
pub const ATTR_AC_IP: u8 = 16;

/// En-tête Portal V2 : VER(1) TYPE(1) PKGLEN(2 BE) SEQNUM(4 BE) ERRORCODE(4 BE).
pub fn build_packet(ptype: u8, seq: u32, errcode: u32, attrs: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12 + attrs.len());
    pkt.push(2);
    pkt.push(ptype);
    let len = (12 + attrs.len()) as u16;
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&errcode.to_be_bytes());
    pkt.extend_from_slice(attrs);
    pkt
}

/// TLV : TYPE(1) LENGTH(2 BE) VALUE(LENGTH).
pub fn attrs_packed(list: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (t, v) in list {
        out.push(*t);
        out.extend_from_slice(&(v.len() as u16).to_be_bytes());
        out.extend_from_slice(v);
    }
    out
}

fn attrs(list: &[(u8, &[u8])]) -> Vec<u8> {
    attrs_packed(
        &list
            .iter()
            .map(|(t, v)| (*t, v.to_vec()))
            .collect::<Vec<_>>(),
    )
}

/// Retourne (type, seq, errorcode, attributs).
pub fn parse_packet(pkt: &[u8]) -> Result<(u8, u32, u32, PortalAttrs)> {
    if pkt.len() < 12 {
        return Err(anyhow!("Paquet Portal trop court ({} octets)", pkt.len()));
    }
    let ptype = pkt[1];
    let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let seq = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    let errcode = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
    let mut attrs = Vec::new();
    let mut i = 12;
    while i + 3 <= pkt.len().min(len) {
        let t = pkt[i];
        let alen = u16::from_be_bytes([pkt[i + 1], pkt[i + 2]]) as usize;
        let end = i + 3 + alen;
        if end > pkt.len() {
            break;
        }
        attrs.push((t, pkt[i + 3..end].to_vec()));
        i = end;
    }
    Ok((ptype, seq, errcode, attrs))
}

pub fn parse_ipv4(s: &str) -> Result<[u8; 4]> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 4 {
        return Err(anyhow!("Adresse AC invalide : {s:?}"));
    }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        out[i] = p.parse::<u8>()?;
    }
    Ok(out)
}

pub fn md5_hex(data: &[u8]) -> String {
    let mut h = Md5::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn next_seq() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(1);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_round_trip() {
        let attrs = attrs_packed(&[
            (ATTR_USERNAME, b"aabbccddeeff".to_vec()),
            (ATTR_AC_IP, vec![10, 0, 0, 1]),
        ]);
        let pkt = build_packet(TYPE_REQ_AUTH, 42, 0, &attrs);
        let (ptype, seq, errcode, parsed) = parse_packet(&pkt).unwrap();
        assert_eq!(ptype, TYPE_REQ_AUTH);
        assert_eq!(seq, 42);
        assert_eq!(errcode, 0);
        assert_eq!(
            parsed
                .iter()
                .find(|(t, _)| *t == ATTR_USERNAME)
                .map(|(_, v)| v.clone())
                .unwrap(),
            b"aabbccddeeff".to_vec()
        );
        assert_eq!(
            parsed
                .iter()
                .find(|(t, _)| *t == ATTR_AC_IP)
                .map(|(_, v)| v.clone())
                .unwrap(),
            vec![10, 0, 0, 1]
        );
    }

    #[test]
    fn packets_constructeur() {
        let d = HuaweiDriver::new("10.0.0.1:2000".into(), "secret".into());
        assert_eq!(d.challenge_packet(1, [10, 0, 0, 1])[0], 2);
        let (ptype, _, _, attrs) = parse_packet(&d.challenge_packet(1, [10, 0, 0, 1])).unwrap();
        assert_eq!(ptype, TYPE_REQ_CHALLENGE);
        assert!(attrs.iter().any(|(t, _)| *t == ATTR_AC_IP));
    }

    #[test]
    fn parse_ipv4_valide_et_invalide() {
        assert_eq!(parse_ipv4("192.168.1.10").unwrap(), [192, 168, 1, 10]);
        assert!(parse_ipv4("abc").is_err());
    }

    #[test]
    fn md5_hex_connu() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    }
}
