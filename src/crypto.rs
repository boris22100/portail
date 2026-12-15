use aes_gcm::{
    aead::{rand_core::RngCore, Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Result};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("Erreur hash Argon2: {e}"))?
        .to_string();
    Ok(hash)
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Hash déterministe avec pepper (clé maître) pour lookup rapide des vouchers
pub fn hash_voucher(code: &str, master_key: &[u8; 32]) -> String {
    hash_with_pepper(code.trim().to_uppercase().as_bytes(), master_key)
}

/// Hash déterministe avec pepper pour les jetons de session (sans normalisation)
pub fn hash_token(token: &str, master_key: &[u8; 32]) -> String {
    hash_with_pepper(token.as_bytes(), master_key)
}

fn hash_with_pepper(value: &[u8], master_key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(master_key);
    hasher.update(value);
    hex::encode(hasher.finalize())
}

pub fn generate_voucher_code() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let raw = hex::encode(bytes).to_uppercase();
    format!(
        "{}-{}-{}-{}",
        &raw[0..4],
        &raw[4..8],
        &raw[8..12],
        &raw[12..16]
    )
}

pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

const BASE32_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Génère un secret TOTP encodé en base32 (20 octets d'entropie)
pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let value = (u64::from(buf[0]) << 32)
            | (u64::from(buf[1]) << 24)
            | (u64::from(buf[2]) << 16)
            | (u64::from(buf[3]) << 8)
            | u64::from(buf[4]);
        let n_chars = (chunk.len() * 8).div_ceil(5);
        for i in 0..n_chars {
            let idx = ((value >> (35 - i * 5)) & 0x1f) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    out
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase() as u8)
        .collect();
    if clean.iter().any(|c| !BASE32_ALPHABET.contains(c)) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 5 / 8);
    let mut bits: u32 = 0;
    let mut acc: u32 = 0;
    for &c in &clean {
        acc = (acc << 5) | BASE32_ALPHABET.iter().position(|b| *b == c)? as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Code TOTP RFC 6238 (SHA-1, pas de 30 s, 6 chiffres) à l'instant `unix_ts`
pub fn totp_at(secret_base32: &str, unix_ts: i64) -> Result<String> {
    let secret = base32_decode(secret_base32).ok_or_else(|| anyhow!("Secret TOTP invalide"))?;
    let counter = (unix_ts / 30) as u64;
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&secret).map_err(|e| anyhow!("HMAC: {e}"))?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let code = (u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]) % 1_000_000) as u64;
    Ok(format!("{code:06}"))
}

/// Vérifie un code TOTP avec une tolérance de ±1 pas (30 s)
pub fn verify_totp(secret_base32: &str, code: &str, unix_ts: i64) -> bool {
    verify_totp_counter(secret_base32, code, unix_ts).is_some()
}

/// Comme `verify_totp`, mais retourne le compteur de pas (30 s) qui a
/// validé le code : permet de bloquer le rejeu d'un même code.
pub fn verify_totp_counter(secret_base32: &str, code: &str, unix_ts: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    (0..=2).find_map(|step| {
        let counter = unix_ts.div_euclid(30) - 1 + step as i64;
        totp_at(secret_base32, counter * 30)
            .ok()
            .filter(|expected| constant_time_eq(expected, code))
            .map(|_| counter)
    })
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn srgb_channel_lin(c: f64) -> f64 {
    if c <= 0.03928 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn relative_luminance(r: u8, g: u8, b: u8) -> f64 {
    let (r, g, b) = (r as f64 / 255.0, g as f64 / 255.0, b as f64 / 255.0);
    0.2126 * srgb_channel_lin(r) + 0.7152 * srgb_channel_lin(g) + 0.0722 * srgb_channel_lin(b)
}

pub fn parse_hex_color(color: &str) -> Option<(u8, u8, u8)> {
    let hex = color.strip_prefix('#')?;
    if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some((r, g, b))
}

/// Ratio de contraste WCAG 2.1 entre une couleur hexadécimale et le blanc
/// (couleur du texte des boutons des thèmes Clair/Sombre).
pub fn contrast_ratio_vs_white(color: &str) -> Option<f64> {
    let (r, g, b) = parse_hex_color(color)?;
    let l1 = relative_luminance(r, g, b);
    let l2 = relative_luminance(255, 255, 255);
    let (min, max) = if l1 < l2 { (l1, l2) } else { (l2, l1) };
    Some((max + 0.05) / (min + 0.05))
}

pub fn encrypt_secret(plaintext: &str, key: &[u8; 32]) -> Result<String> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| anyhow!("Erreur chiffrement AES-GCM: {e}"))?;
    let mut out = nonce_bytes.to_vec();
    out.extend_from_slice(&ciphertext);
    Ok(hex::encode(out))
}

pub fn decrypt_secret(hex_data: &str, key: &[u8; 32]) -> Result<String> {
    let data = hex::decode(hex_data)?;
    if data.len() < 13 {
        return Err(anyhow!("Données chiffrées invalides"));
    }
    let (nonce_bytes, ciphertext) = data.split_at(12);
    let cipher = Aes256Gcm::new(key.into());
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|e| anyhow!("Erreur déchiffrement AES-GCM: {e}"))?;
    Ok(String::from_utf8(plaintext)?)
}

pub fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2_password_roundtrip() {
        let hash = hash_password("SuperSecret123!").expect("hash failed");
        assert!(verify_password("SuperSecret123!", &hash));
        assert!(!verify_password("WrongPass", &hash));
    }

    #[test]
    fn test_totp_rfc6238_vector() {
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(totp_at(&secret, 59).unwrap(), "287082");
        assert_eq!(totp_at(&secret, 1111111109).unwrap(), "081804");
        assert_eq!(totp_at(&secret, 1234567890).unwrap(), "005924");
    }

    #[test]
    fn test_totp_verify_tolerance_and_reject() {
        let secret = base32_encode(b"12345678901234567890");
        let now = 59_i64;
        assert!(verify_totp(&secret, "287082", now));
        assert!(verify_totp(
            &secret,
            totp_at(&secret, now - 30).unwrap().as_str(),
            now
        ));
        assert!(!verify_totp(&secret, "000000", now));
        assert!(!verify_totp(&secret, "28708", now));
        assert!(!verify_totp(&secret, "28708a", now));
        assert!(!verify_totp("!!!invalide!!!", "123456", now));
        assert_eq!(verify_totp_counter(&secret, "287082", now), Some(1));
        assert_eq!(verify_totp_counter(&secret, "000000", now), None);
    }

    #[test]
    fn test_totp_secret_roundtrip() {
        let secret = generate_totp_secret();
        assert!(secret.len() >= 32);
        assert_eq!(base32_decode(&secret).unwrap().len(), 20);
    }

    #[test]
    fn test_voucher_hash_deterministic() {
        let key = [42u8; 32];
        assert_eq!(
            hash_voucher("ab123-cd456", &key),
            hash_voucher(" AB123-CD456 ", &key)
        );
    }

    #[test]
    fn test_voucher_format() {
        let code = generate_voucher_code();
        assert_eq!(code.len(), 19);
        assert_eq!(&code[4..5], "-");
        assert_eq!(&code[9..10], "-");
        assert_eq!(&code[14..15], "-");
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert!(constant_time_eq("", ""));
    }

    #[test]
    fn test_session_token_uniqueness() {
        let a = generate_session_token();
        let b = generate_session_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }

    #[test]
    fn test_parse_hex_color() {
        assert_eq!(parse_hex_color("#1d4ed8"), Some((0x1d, 0x4e, 0xd8)));
        assert_eq!(parse_hex_color("1d4ed8"), None);
        assert_eq!(parse_hex_color("#12345"), None);
        assert_eq!(parse_hex_color("#gggggg"), None);
    }

    #[test]
    fn test_contrast_ratio_vs_white() {
        let dark_blue = contrast_ratio_vs_white("#1d4ed8").unwrap();
        assert!(
            dark_blue >= 4.5,
            "1d4ed8 devrait passer AA, ratio {dark_blue}"
        );
        let yellow = contrast_ratio_vs_white("#ffff00").unwrap();
        assert!(yellow < 2.0, "jaune sur blanc doit échouer, ratio {yellow}");
        assert_eq!(contrast_ratio_vs_white("#ffffff"), Some(1.0));
        assert_eq!(contrast_ratio_vs_white("nonsense"), None);
    }

    #[test]
    fn test_aes_gcm_roundtrip() {
        let key = [7u8; 32];
        let enc = encrypt_secret("unifi-api-secret", &key).expect("encrypt failed");
        let dec = decrypt_secret(&enc, &key).expect("decrypt failed");
        assert_eq!(dec, "unifi-api-secret");
    }

    #[test]
    fn test_escape_html_xss() {
        assert_eq!(
            escape_html("<script>alert('xss')</script>"),
            "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"
        );
    }
}
