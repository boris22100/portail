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
    loop {
        let (n, peer) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "RADIUS : erreur de réception");
                continue;
            }
        };
        let pool = pool.clone();
        let secret = secret.clone();
        let socket = Arc::clone(&socket);
        let pkt = buf[..n].to_vec();
        tokio::spawn(async move {
            match handle_packet(&pkt, &secret, &pool).await {
                Ok(Some(resp)) => {
                    if let Err(e) = socket.send_to(&resp, peer).await {
                        warn!(error = %e, "RADIUS : envoi de réponse impossible");
                    }
                }
                Ok(None) => {}
                Err(e) => warn!(error = %e, "RADIUS : paquet ignoré"),
            }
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
    let req_auth = &pkt[4..20];
    let attrs = &pkt[20..len];

    // Vérification de l'authenticateur de requête (RFC 2865 §3).
    let mut expect = Md5::new();
    expect.update(&pkt[..len]);
    expect.update(secret.as_bytes());
    if hex::encode(expect.finalize()) != hex::encode(req_auth) {
        return Err(anyhow!("authenticateur RADIUS invalide (secret erroné ?)"));
    }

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
        pkt.push(v.len() as u8);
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
