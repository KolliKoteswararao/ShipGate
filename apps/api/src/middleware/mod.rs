pub mod auth;
pub mod rate_limit;
pub mod rbac;
pub mod security_headers;
pub mod ssrf_guard;

use std::net::{IpAddr, SocketAddr};

use axum::extract::ConnectInfo;
use axum::http::request::Parts;
use axum::http::HeaderMap;

/// Resolves the client IP. Proxy headers are honoured only when
/// `TRUST_PROXY_HEADERS=true` (i.e. the API is reachable solely through our
/// nginx, which overwrites `X-Forwarded-For`); we take the right-most entry,
/// the one appended by our own proxy, so clients cannot spoof it.
pub fn client_ip_from(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_proxy: bool,
) -> Option<IpAddr> {
    if trust_proxy {
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
        {
            return Some(ip);
        }
    }
    peer.map(|p| p.ip())
}

pub fn client_ip(parts: &Parts, trust_proxy: bool) -> Option<IpAddr> {
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    client_ip_from(&parts.headers, peer, trust_proxy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_headers_ignored_unless_trusted() {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "1.2.3.4, 9.9.9.9".parse().unwrap());
        let peer: SocketAddr = "10.0.0.2:5555".parse().unwrap();
        assert_eq!(client_ip_from(&h, Some(peer), false), Some(peer.ip()));
        assert_eq!(
            client_ip_from(&h, Some(peer), true),
            Some("9.9.9.9".parse().unwrap())
        );
    }
}
