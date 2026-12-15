use axum::http::HeaderMap;
use std::net::SocketAddr;

/// IP client : l'entête `X-Forwarded-For` n'est lu que si l'opérateur déclare
/// `TRUST_PROXY_HEADERS=true` (déploiement derrière un reverse proxy) ; sinon
/// l'adresse socket est utilisée, ce qui empêche la falsification de l'IP
/// (contournement du rate limiting, fausse piste d'audit).
pub fn client_ip(headers: &HeaderMap, connect_info: SocketAddr, trust_xff: bool) -> String {
    if trust_xff {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    } else {
        None
    }
    .unwrap_or_else(|| connect_info.ip().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_ip_xff_preferred() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::HeaderName::from_static("x-forwarded-for"),
            axum::http::HeaderValue::from_static("1.2.3.4, 5.6.7.8"),
        );
        let addr: SocketAddr = "9.9.9.9:80".parse().unwrap();
        assert_eq!(client_ip(&headers, addr, true), "1.2.3.4");
    }

    #[test]
    fn test_client_ip_fallback_connect_info() {
        let headers = HeaderMap::new();
        let addr: SocketAddr = "9.9.9.9:80".parse().unwrap();
        assert_eq!(client_ip(&headers, addr, true), "9.9.9.9");
    }

    #[test]
    fn test_client_ip_ignores_xff_unless_trusted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::HeaderName::from_static("x-forwarded-for"),
            axum::http::HeaderValue::from_static("1.2.3.4"),
        );
        let addr: SocketAddr = "9.9.9.9:80".parse().unwrap();
        assert_eq!(client_ip(&headers, addr, false), "9.9.9.9");
        assert_eq!(client_ip(&headers, addr, true), "1.2.3.4");
    }
}
