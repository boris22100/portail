use crate::db::DbPool;
use anyhow::{anyhow, Result};
use md5::{Digest, Md5};
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::{info, warn};

pub const CODE_ACCESS_REQUEST: u8 = 1;
pub const CODE_ACCESS_ACCEPT: u8 = 2;
pub const CODE_ACCESS_REJECT: u8 = 3;

pub const ATTR_USER_NAME: u8 = 1;
pub const ATTR_USER_PASSWORD: u8 = 2;
pub const ATTR_SESSION_TIMEOUT: u8 = 27;
pub const ATTR_CALLING_STATION_ID: u8 = 31;

/// Serveur RADIUS minimal (RFC 2865, PAP) : les NAS (Aruba Instant, Catalyst
/// 9800, AC Huawei en relais RADIUS) envoient leurs requêtes d'authentification
/// ici ; le portail accepte les MAC qui disposent d'une session active
/// (créée par la validation du code sur le portail) et rejette le reste.
pub async fn run(listen: String, secret: String, pool: DbPool) -> Result<()> {
    let socket = Arc::new(tokio::net::UdpSocket::bind(&listen).await?);
    info!(%listen, "Serveur RADIUS à l'écoute (authentification des NAS)");
    let mut buf = vec![0u8; 4096];
    let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    loop {
        let (n, peer) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "RADIUS : erreur de réception");
                continue;
            }
        };
        // Plafond de concurrence : on laisse tomber les paquets au-delà de 64
        // réponses en cours (les NAS retransmettent).
        if in_flight.load(std::sync::atomic::Ordering::Relaxed) >= 64 {
            warn!("RADIUS : surcharge, paquet abandonné (retransmission NAS attendue)");
            continue;
        }
        let pool = pool.clone();
        let secret = secret.clone();
        let socket = Arc::clone(&socket);
        let in_flight = Arc::clone(&in_flight);
        let pkt = buf[..n].to_vec();
        in_flight.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tokio::spawn(async move {
            match handle_packet(&pkt, &secret, &pool).await {
                Ok(Some(resp)) => {
                    if let Err(e) = socket.send_to(&resp, peer).await {
                        warn!(error = %e, "RADIUS : envoi de réponse impossible");
                    }
                }
                Ok(None) => {}
                Err(e) => warn!(error = %e, "RADIUS : paquet ignoré"),
            };
            in_flight.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
    }
}

/// Retourne la réponse à envoyer, ou None si rien à répondre.
pub async fn handle_packet(pkt: &[u8], secret: &str, pool: &DbPool) -> Result<Option<Vec<u8>>> {
    if pkt.len() < 20 {
        return Err(anyhow!("paquet trop court"));
    }
    let code = pkt[0];
    if code != CODE_ACCESS_REQUEST {
        return Ok(None);
    }
    let id = pkt[1];
    let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if len > pkt.len() {
        return Err(anyhow!("longueur RADIUS incohérente"));
    }
    // Authenticateur de requête : aléatoire côté NAS (RFC 2865 §3) — il n'est
    // pas vérifiable par le serveur. L'authentification du NAS passe par le
    // secret partagé, prouvé par l'authenticateur de RÉPONSE
    // (MD5(Code|ID|Longueur|ReqAuth|Attributs|Secret)), que seul un pair
    // détenant le secret peut valider côté client NAS.
    let req_auth = &pkt[4..20];
    let attrs = &pkt[20..len];

    let list = parse_attrs(attrs);
    let user_name = get_str(&list, ATTR_USER_NAME).unwrap_or_default();
    let _user_password = decode_user_password(
        get(&list, ATTR_USER_PASSWORD).unwrap_or_default(),
        req_auth,
        secret,
    );
    let calling_station = normalize_mac(
        &get_str(&list, ATTR_CALLING_STATION_ID).unwrap_or_else(|| user_name.clone()),
    );

    let remaining = session_remaining(pool, &calling_station).await.unwrap_or(0);
    let reply_code = if remaining > 0 {
        CODE_ACCESS_ACCEPT
    } else {
        CODE_ACCESS_REJECT
    };
    let mut attrs_out: Vec<(u8, Vec<u8>)> = Vec::new();
    if reply_code == CODE_ACCESS_ACCEPT {
        attrs_out.push((
            ATTR_SESSION_TIMEOUT,
            (remaining as u32).to_be_bytes().to_vec(),
        ));
    }
    Ok(Some(build_response(
        reply_code, id, req_auth, &attrs_out, secret,
    )))
}

pub fn build_response(
    code: u8,
    id: u8,
    req_auth: &[u8],
    attrs: &[(u8, Vec<u8>)],
    secret: &str,
) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.push(code);
    pkt.push(id);
    let len = (20 + attrs.iter().map(|(_, v)| 2 + v.len()).sum::<usize>()) as u16;
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(req_auth);
    for (t, v) in attrs {
        pkt.push(*t);
        pkt.push(v.len() as u8 + 2);
        pkt.extend_from_slice(v);
    }
    // Response Authenticator = MD5(Code|ID|Length|RequestAuth|Attrs|Secret)
    let mut h = Md5::new();
    h.update(&pkt);
    h.update(secret.as_bytes());
    let digest = h.finalize();
    let resp_auth_start = 4;
    pkt[resp_auth_start..20].copy_from_slice(&digest);
    pkt
}

pub fn parse_attrs(attrs: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 <= attrs.len() {
        let t = attrs[i];
        let l = attrs[i + 1] as usize;
        if l < 2 || i + l > attrs.len() {
            break;
        }
        out.push((t, attrs[i + 2..i + l].to_vec()));
        i += l;
    }
    out
}

pub fn get(list: &[(u8, Vec<u8>)], t: u8) -> Option<&[u8]> {
    list.iter()
        .find(|(k, _)| *k == t)
        .map(|(_, v)| v.as_slice())
}

pub fn get_str(list: &[(u8, Vec<u8>)], t: u8) -> Option<String> {
    get(list, t).map(|v| String::from_utf8_lossy(v).to_string())
}

/// Déchiffrement User-Password (RFC 2865 §5.2) : XOR chaîné avec
/// MD5(Secret + RequestAuth) puis MD5(Secret + bloc précédent).
pub fn decode_user_password(enc: &[u8], req_auth: &[u8], secret: &str) -> String {
    if enc.is_empty() || !enc.len().is_multiple_of(16) {
        return String::new();
    }
    let mut out = Vec::with_capacity(enc.len());
    let mut prev = {
        let mut h = Md5::new();
        h.update(secret.as_bytes());
        h.update(req_auth);
        h.finalize().to_vec()
    };
    for block in enc.chunks(16) {
        let mut h = Md5::new();
        h.update(secret.as_bytes());
        h.update(&prev);
        let mask = h.finalize();
        let plain: Vec<u8> = block.iter().zip(mask.iter()).map(|(a, b)| a ^ b).collect();
        out.extend_from_slice(&plain);
        prev = block.to_vec();
    }
    let trimmed: &[u8] = match out.iter().position(|b| *b == 0) {
        Some(i) => &out[..i],
        None => &out,
    };
    String::from_utf8_lossy(trimmed).to_string()
}

/// AA-BB-CC-DD-EE-FF / aabbccddeeff / aa:bb:… → aa:bb:cc:dd:ee:ff
pub fn normalize_mac(raw: &str) -> String {
    let hexonly: String = raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase();
    if hexonly.len() != 12 {
        return hexonly;
    }
    hexonly
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_string())
        .collect::<Vec<_>>()
        .join(":")
}

async fn session_remaining(pool: &DbPool, mac: &str) -> Option<i64> {
    if mac.len() != 17 {
        return None;
    }
    let now = crate::db::now_ts();
    sqlx::query_scalar::<_, i64>(crate::db::q(
        "SELECT MAX(expires_at) FROM sessions WHERE client_mac = ? AND expires_at > ?",
    ))
    .bind(mac)
    .bind(now)
    .fetch_one(pool)
    .await
    .ok()
    .map(|max| max - now)
}

pub fn peer_log(peer: SocketAddr) -> String {
    peer.ip().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access_request(user: &str, calling: &str) -> Vec<u8> {
        let auth: [u8; 16] = rand_auth();
        let mut attrs = Vec::new();
        attrs.push(ATTR_USER_NAME);
        attrs.push(user.len() as u8 + 2);
        attrs.extend_from_slice(user.as_bytes());
        attrs.push(ATTR_CALLING_STATION_ID);
        attrs.push(calling.len() as u8 + 2);
        attrs.extend_from_slice(calling.as_bytes());
        let mut pkt = Vec::new();
        pkt.push(CODE_ACCESS_REQUEST);
        pkt.push(7);
        pkt.extend_from_slice(&((20 + attrs.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&auth);
        pkt.extend_from_slice(&attrs);
        pkt
    }

    fn rand_auth() -> [u8; 16] {
        let mut a = [0u8; 16];
        for (i, b) in a.iter_mut().enumerate() {
            *b = ((i as u16) * 17 + 3) as u8;
        }
        a
    }

    async fn pool_with_session(mac: &str, expires_in: i64) -> crate::db::DbPool {
        let path = std::env::temp_dir().join(format!(
            "portail-radius-test-{}-{}.db",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let pool = crate::db::init_db(path.to_str().unwrap()).await.unwrap();
        let now = crate::db::now_ts();
        sqlx::query(
            crate::db::q("INSERT INTO sessions (id, client_mac, ap_mac, driver_type, auth_method, authorized_at, expires_at, consent_version, site)
             VALUES (?, ?, 'ap1', 'aruba', 'voucher', ?, ?, 'v1', 'default')"),
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(mac)
        .bind(now)
        .bind(now + expires_in)
        .execute(&pool)
        .await
        .unwrap();
        pool
    }

    #[tokio::test]
    async fn accept_avec_session_active_et_authenticateur_de_reponse() {
        let pool = pool_with_session("aa:bb:cc:dd:ee:ff", 3600).await;
        let pkt = access_request("aa-bb-cc-dd-ee-ff", "AA-BB-CC-DD-EE-FF");
        let resp = handle_packet(&pkt, "secret-test", &pool)
            .await
            .unwrap()
            .expect("réponse attendue");
        assert_eq!(resp[0], CODE_ACCESS_ACCEPT);
        let len = u16::from_be_bytes([resp[2], resp[3]]) as usize;
        let mut h = Md5::new();
        let mut verif = resp.clone();
        verif[4..20].copy_from_slice(&pkt[4..20]);
        h.update(&verif[..len]);
        h.update(b"secret-test");
        assert_eq!(&resp[4..20], &h.finalize()[..], "authenticateur de réponse");
        let mut timeout: Option<u32> = None;
        let mut i = 20;
        while i + 2 <= len {
            let (t, l) = (resp[i], resp[i + 1] as usize);
            assert!(l >= 2 && i + l <= len, "TLV incohérent (type {t}, len {l})");
            if t == ATTR_SESSION_TIMEOUT {
                timeout = Some(u32::from_be_bytes([
                    resp[i + 2],
                    resp[i + 3],
                    resp[i + 4],
                    resp[i + 5],
                ]));
            }
            i += l;
        }
        let remaining = timeout.expect("Session-Timeout présent");
        assert!(
            remaining > 0 && remaining <= 3600,
            "Session-Timeout = {remaining}"
        );
    }

    #[tokio::test]
    async fn reject_sans_session_ou_session_expiree() {
        let pool = pool_with_session("aa:bb:cc:dd:ee:ff", -10).await;
        let pkt = access_request("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff");
        let resp = handle_packet(&pkt, "secret-test", &pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp[0], CODE_ACCESS_REJECT);

        let pkt = access_request("11:22:33:44:55:66", "11:22:33:44:55:66");
        let resp = handle_packet(&pkt, "secret-test", &pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp[0], CODE_ACCESS_REJECT);
    }

    #[tokio::test]
    async fn paquet_trop_court_et_code_inconnu() {
        let pool = pool_with_session("aa:bb:cc:dd:ee:ff", 60).await;
        assert!(handle_packet(&[0u8; 10], "s", &pool).await.is_err());
        let mut pkt = access_request("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff");
        pkt[0] = 4;
        assert!(handle_packet(&pkt, "s", &pool).await.unwrap().is_none());
    }

    #[test]
    fn normalize_mac_formats_constructeurs() {
        assert_eq!(normalize_mac("AA:BB:CC:DD:EE:FF"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(normalize_mac("aa-bb-cc-dd-ee-ff"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(normalize_mac("AABBCCDDEEFF"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(normalize_mac("aabb.ccdd.eeff"), "aa:bb:cc:dd:ee:ff");
    }
}
