use axum::http::HeaderMap;
use std::net::SocketAddr;

pub fn client_ip(headers: &HeaderMap, connect_info: SocketAddr) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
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
        assert_eq!(client_ip(&headers, addr), "1.2.3.4");
    }

    #[test]
    fn test_client_ip_fallback_connect_info() {
        let headers = HeaderMap::new();
        let addr: SocketAddr = "9.9.9.9:80".parse().unwrap();
        assert_eq!(client_ip(&headers, addr), "9.9.9.9");
    }
}
