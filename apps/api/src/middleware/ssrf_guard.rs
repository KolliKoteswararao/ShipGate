//! SSRF guard for every user-supplied URL.
//!
//! 1. Parse with the WHATWG URL parser (normalizes `http://2130706433/`,
//!    `http://0x7f.1/`, `http://[::ffff:127.0.0.1]/` etc. to canonical IPs).
//! 2. Allow only `http`/`https`, no credentials, no denylisted hostnames.
//! 3. Resolve DNS and reject the target if **any** resolved address is
//!    loopback, private (RFC1918/ULA), link-local (incl. 169.254.169.254 cloud
//!    metadata), CGNAT, multicast, reserved, documentation, or an IPv6
//!    transition address embedding one of those.
//! 4. Return the vetted addresses so callers connect to exactly those IPs
//!    (DNS pinning defeats rebinding) with redirects disabled.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use url::{Host, Url};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SsrfError {
    #[error("invalid URL")]
    InvalidUrl,
    #[error("only http and https URLs are allowed")]
    BadScheme,
    #[error("URLs with embedded credentials are not allowed")]
    Credentials,
    #[error("target host is not allowed")]
    ForbiddenHost,
    #[error("target resolves to a non-public address")]
    ForbiddenAddress,
    #[error("target host could not be resolved")]
    Unresolvable,
}

/// A URL whose host resolved only to public addresses.
#[derive(Debug, Clone)]
pub struct PublicTarget {
    pub url: Url,
    pub host: String,
    pub addrs: Vec<SocketAddr>,
}

const DENIED_HOST_SUFFIXES: &[&str] = &[
    "localhost",
    "localdomain",
    "local",
    "internal",
    "intranet",
    "lan",
    "home.arpa",
    "metadata.google.internal",
    "metadata",
];

pub fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()                                   // 0.0.0.0
        || o[0] == 0                                      // 0.0.0.0/8 "this network"
        || ip.is_loopback()                               // 127.0.0.0/8
        || ip.is_private()                                // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()                             // 169.254/16 (cloud metadata)
        || (o[0] == 100 && (o[1] & 0xc0) == 64)           // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)        // 192.0.0.0/24 IETF
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)        // 192.0.2.0/24 TEST-NET-1
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)      // 192.88.99.0/24 6to4 relay
        || (o[0] == 198 && (o[1] & 0xfe) == 18)           // 198.18.0.0/15 benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)     // 198.51.100.0/24 TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)      // 203.0.113.0/24 TEST-NET-3
        || ip.is_multicast()                              // 224.0.0.0/4
        || o[0] >= 240 // 240.0.0.0/4 reserved + broadcast
}

pub fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = embedded_ipv4(ip) {
        return is_forbidden_ipv4(v4);
    }
    let s = ip.segments();
    ip.is_unspecified()                                   // ::
        || ip.is_loopback()                               // ::1
        || ip.is_multicast()                              // ff00::/8
        || (s[0] & 0xfe00) == 0xfc00                      // fc00::/7 unique local
        || (s[0] & 0xffc0) == 0xfe80                      // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0                      // fec0::/10 site-local (deprecated)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // 100::/64 discard
        || (s[0] == 0x2001 && s[1] < 0x0200)              // 2001::/23 IETF (incl. Teredo 2001::/32)
        || (s[0] == 0x2001 && s[1] == 0x0db8)             // 2001:db8::/32 documentation
        || (s[0] == 0x3fff && s[1] < 0x1000)              // 3fff::/20 documentation
        || (s[0] == 0x5f00)                               // 5f00::/16 SRv6 SIDs
        || s[0] == 0 // remaining ::/16 (IPv4-compatible etc.)
}

/// IPv4 addresses smuggled inside IPv6: mapped (::ffff:a.b.c.d), NAT64
/// (64:ff9b::/96 and 64:ff9b:1::/48) and 6to4 (2002::/16).
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let tail =
        |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    if let Some(v4) = ip.to_ipv4_mapped() {
        return Some(v4);
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && (s[2..6].iter().all(|x| *x == 0) || s[2] == 0x0001) {
        return Some(tail(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return Some(tail(s[1], s[2]));
    }
    None
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn allowed(ip: IpAddr, dev_allow: &[ipnet::IpNet]) -> bool {
    dev_allow.iter().any(|n| n.contains(&ip))
}

/// Static checks that need no network access. Returns the parsed URL.
pub fn validate_url_shape(raw: &str) -> Result<Url, SsrfError> {
    validate_url_shape_with(raw, &[])
}

/// As [`validate_url_shape`], with an explicit development-only allowlist
/// (`SSRF_DEV_ALLOW_CIDRS`, refused by config in production).
pub fn validate_url_shape_with(raw: &str, dev_allow: &[ipnet::IpNet]) -> Result<Url, SsrfError> {
    if raw.len() > 2048 || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SsrfError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| SsrfError::InvalidUrl)?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(SsrfError::BadScheme);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SsrfError::Credentials);
    }
    match url.host() {
        None => return Err(SsrfError::InvalidUrl),
        Some(Host::Ipv4(v4)) if is_forbidden_ipv4(v4) && !allowed(v4.into(), dev_allow) => {
            return Err(SsrfError::ForbiddenAddress)
        }
        Some(Host::Ipv6(v6)) if is_forbidden_ipv6(v6) && !allowed(v6.into(), dev_allow) => {
            return Err(SsrfError::ForbiddenAddress)
        }
        Some(Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if !d.contains('.') {
                return Err(SsrfError::ForbiddenHost);
            }
            if DENIED_HOST_SUFFIXES
                .iter()
                .any(|s| d == *s || d.ends_with(&format!(".{s}")))
            {
                return Err(SsrfError::ForbiddenHost);
            }
        }
        _ => {}
    }
    if url.port() == Some(0) {
        return Err(SsrfError::InvalidUrl);
    }
    Ok(url)
}

/// Rejects the set if it is empty or *any* address is non-public.
pub fn check_resolved(addrs: &[SocketAddr]) -> Result<(), SsrfError> {
    check_resolved_with(addrs, &[])
}

pub fn check_resolved_with(
    addrs: &[SocketAddr],
    dev_allow: &[ipnet::IpNet],
) -> Result<(), SsrfError> {
    if addrs.is_empty() {
        return Err(SsrfError::Unresolvable);
    }
    if addrs
        .iter()
        .any(|a| is_forbidden_ip(a.ip()) && !allowed(a.ip(), dev_allow))
    {
        return Err(SsrfError::ForbiddenAddress);
    }
    Ok(())
}

/// Full validation including DNS resolution.
pub async fn resolve_public_target(raw: &str) -> Result<PublicTarget, SsrfError> {
    resolve_public_target_with(raw, &[]).await
}

pub async fn resolve_public_target_with(
    raw: &str,
    dev_allow: &[ipnet::IpNet],
) -> Result<PublicTarget, SsrfError> {
    let url = validate_url_shape_with(raw, dev_allow)?;
    let host = url
        .host_str()
        .ok_or(SsrfError::InvalidUrl)?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port_or_known_default().ok_or(SsrfError::InvalidUrl)?;
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| SsrfError::Unresolvable)?
    .map_err(|_| SsrfError::Unresolvable)?
    .collect();
    check_resolved_with(&addrs, dev_allow)?;
    Ok(PublicTarget { url, host, addrs })
}

/// An HTTP client that can only reach the vetted addresses of `target`:
/// DNS pinned, no redirects, no proxies, tight timeouts.
/// Development only (`SCAN_DEV_CA_FILE`, refused by config in production):
/// extra root certificates the live scanner trusts, so a local staging stack
/// behind a private CA can be scanned over real HTTPS.
static DEV_ROOTS: std::sync::OnceLock<Vec<reqwest::Certificate>> = std::sync::OnceLock::new();

/// Installs the development CA bundle once at startup. Fails on unreadable or
/// non-certificate input so a typo never silently disables the setting.
pub fn install_dev_roots(pem: &[u8]) -> anyhow::Result<usize> {
    let certs = reqwest::Certificate::from_pem_bundle(pem)?;
    anyhow::ensure!(!certs.is_empty(), "no certificates found");
    let n = certs.len();
    DEV_ROOTS
        .set(certs)
        .map_err(|_| anyhow::anyhow!("development CA already installed"))?;
    Ok(n)
}

pub fn pinned_client(target: &PublicTarget) -> reqwest::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder();
    for c in DEV_ROOTS.get().into_iter().flatten() {
        b = b.add_root_certificate(c.clone());
    }
    b.resolve_to_addrs(&target.host, &target.addrs)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .user_agent("ShipGate-Scanner/0.1 (+https://shipgate.dev)")
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ipv4_private_loopback_and_metadata() {
        for ip in [
            "127.0.0.1",
            "127.255.255.254",
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "192.0.0.170",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(is_forbidden_ip(ip.parse().unwrap()), "{ip} must be blocked");
        }
    }

    #[test]
    fn blocks_ipv6_private_and_embedded_ipv4() {
        for ip in [
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::7f00:1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "2001:db8::1",
            "2001::1",
            "100::1",
            "::127.0.0.1",
            "fd00:ec2::254",
        ] {
            assert!(is_forbidden_ip(ip.parse().unwrap()), "{ip} must be blocked");
        }
    }

    #[test]
    fn allows_public_addresses() {
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.215.14",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "2a00:1450:4001::200e",
        ] {
            assert!(
                !is_forbidden_ip(ip.parse().unwrap()),
                "{ip} must be allowed"
            );
        }
    }

    #[test]
    fn rejects_obfuscated_loopback_literals() {
        for url in [
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://0x7f.0.0.1/",
            "http://[::ffff:7f00:1]/",
            "http://[::1]:8080/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00:ec2::254]/",
        ] {
            assert_eq!(
                validate_url_shape(url).unwrap_err(),
                SsrfError::ForbiddenAddress,
                "{url}"
            );
        }
    }

    #[test]
    fn rejects_bad_schemes_credentials_and_internal_names() {
        assert_eq!(
            validate_url_shape("file:///etc/passwd").unwrap_err(),
            SsrfError::BadScheme
        );
        assert_eq!(
            validate_url_shape("gopher://example.com/").unwrap_err(),
            SsrfError::BadScheme
        );
        assert_eq!(
            validate_url_shape("ftp://example.com/").unwrap_err(),
            SsrfError::BadScheme
        );
        assert_eq!(
            validate_url_shape("https://user:pw@example.com/").unwrap_err(),
            SsrfError::Credentials
        );
        for h in [
            "http://localhost/",
            "http://LOCALHOST./",
            "http://api.localhost/",
            "http://metadata.google.internal/",
            "http://db.internal/",
            "http://router.lan/",
            "http://intranet/",
        ] {
            assert_eq!(
                validate_url_shape(h).unwrap_err(),
                SsrfError::ForbiddenHost,
                "{h}"
            );
        }
        assert_eq!(
            validate_url_shape("not a url").unwrap_err(),
            SsrfError::InvalidUrl
        );
        assert!(validate_url_shape("https://example.com/path?q=1").is_ok());
    }

    #[test]
    fn mixed_dns_answers_are_rejected() {
        let public: SocketAddr = "93.184.215.14:443".parse().unwrap();
        let private: SocketAddr = "10.0.0.5:443".parse().unwrap();
        assert!(check_resolved(&[public]).is_ok());
        assert_eq!(
            check_resolved(&[public, private]).unwrap_err(),
            SsrfError::ForbiddenAddress
        );
        assert_eq!(check_resolved(&[]).unwrap_err(), SsrfError::Unresolvable);
    }

    #[tokio::test]
    async fn resolution_of_ip_literals_is_enforced() {
        assert_eq!(
            resolve_public_target("http://127.0.0.1:6379/")
                .await
                .unwrap_err(),
            SsrfError::ForbiddenAddress
        );
        let ok = resolve_public_target("https://93.184.215.14/")
            .await
            .unwrap();
        assert_eq!(
            ok.addrs,
            vec!["93.184.215.14:443".parse::<SocketAddr>().unwrap()]
        );
    }
}
