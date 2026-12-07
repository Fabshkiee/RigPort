use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use url::Url;

use crate::error::{AppError, AppResult};

/// Returns `true` ONLY if `ip` is a globally routable public IP address.
/// Blocks loopback, RFC1918 private, link-local (AWS/GCP/Azure metadata `169.254.169.254`),
/// CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), multicast, unspecified, and IPv4-mapped private IPs.
pub fn validate_ip_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_documentation()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (CGNAT / Tailscale)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // 240.0.0.0/4 (reserved)
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_public_v4(mapped);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let seg0 = ip.segments()[0];
    // ULA fc00::/7
    if (seg0 & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local unicast fe80::/10
    if (seg0 & 0xffc0) == 0xfe80 {
        return false;
    }
    // Documentation 2001:db8::/32
    if seg0 == 0x2001 && ip.segments()[1] == 0x0db8 {
        return false;
    }
    true
}

/// Validates that `url` is `https://`, resolves DNS, verifies EVERY resolved IP is public,
/// and returns pinned `SocketAddr`s to defeat DNS-rebinding TOCTOU.
pub async fn resolve_and_validate_https_url(url: &Url) -> AppResult<(String, Vec<SocketAddr>)> {
    if url.scheme() != "https" {
        return Err(AppError::Forbidden(
            "CIMD client_id URL must use https://".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AppError::Forbidden(
            "CIMD URL must not contain userinfo credentials".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| AppError::BadRequest("CIMD URL missing host".into()))?
        .to_string();
    let port = url.port_or_known_default().unwrap_or(443);

    // If host is an IP literal, validate immediately.
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if !validate_ip_public(ip) {
            return Err(AppError::Forbidden(format!(
                "SSRF guard blocked non-public IP literal '{ip}'"
            )));
        }
        return Ok((host, vec![SocketAddr::new(ip, port)]));
    }

    if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".local") {
        return Err(AppError::Forbidden(format!(
            "SSRF guard blocked local hostname '{host}'"
        )));
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| AppError::BadRequest(format!("DNS resolution failed for '{host}': {e}")))?
        .collect();

    if addrs.is_empty() {
        return Err(AppError::BadRequest(format!(
            "DNS resolution returned no addresses for '{host}'"
        )));
    }

    for addr in &addrs {
        if !validate_ip_public(addr.ip()) {
            return Err(AppError::Forbidden(format!(
                "SSRF guard blocked private/loopback/link-local IP '{}' for host '{host}'",
                addr.ip()
            )));
        }
    }

    Ok((host, addrs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_loopback_private_link_local_and_ipv4_mapped() {
        assert!(!validate_ip_public("127.0.0.1".parse().unwrap()));
        assert!(!validate_ip_public("10.0.0.1".parse().unwrap()));
        assert!(!validate_ip_public("172.16.5.1".parse().unwrap()));
        assert!(!validate_ip_public("192.168.1.1".parse().unwrap()));
        assert!(!validate_ip_public("169.254.169.254".parse().unwrap()));
        assert!(!validate_ip_public("100.64.0.1".parse().unwrap()));
        assert!(!validate_ip_public("::1".parse().unwrap()));
        assert!(!validate_ip_public("fe80::1".parse().unwrap()));
        assert!(!validate_ip_public("fc00::1".parse().unwrap()));
        assert!(!validate_ip_public("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!validate_ip_public(
            "::ffff:169.254.169.254".parse().unwrap()
        ));

        assert!(validate_ip_public("8.8.8.8".parse().unwrap()));
        assert!(validate_ip_public("1.1.1.1".parse().unwrap()));
        assert!(validate_ip_public("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn blocks_ssrf_urls() {
        for bad in [
            "http://example.com/client.json",
            "https://127.0.0.1/client.json",
            "https://10.0.0.1/client.json",
            "https://192.168.1.1/client.json",
            "https://169.254.169.254/latest/meta-data",
            "https://localhost/client.json",
        ] {
            let u = Url::parse(bad).unwrap();
            assert!(
                matches!(
                    resolve_and_validate_https_url(&u).await,
                    Err(AppError::Forbidden(_))
                ),
                "expected {bad} to be blocked"
            );
        }
    }
}
