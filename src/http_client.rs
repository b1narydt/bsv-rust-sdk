//! Shared hardened HTTP client utilities (network feature).
//!
//! Centralizes SSRF IP/hostname classification, dial-time DNS IP pinning
//! (`PublicIpOnlyResolver` defeating DNS rebinding), hardened `reqwest::Client`
//! construction (no automatic redirects, connect + total timeouts), and
//! bounded streaming response-body readers.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;

/// Default TCP/TLS connect timeout for SDK HTTP clients.
pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default total request timeout for SDK HTTP clients.
pub(crate) const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Returns `true` if an IPv4 address is non-public / disallowed for untrusted
/// remote endpoints (loopback, private RFC-1918, link-local / cloud IMDS,
/// broadcast, unspecified, multicast, documentation, CGNAT, benchmarking,
/// IETF protocol assignments, or reserved space).
pub(crate) fn is_non_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_documentation()
        || a == 0 // 0.0.0.0/8 ("this network")
        || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 (RFC 6598 CGNAT)
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 198 && (b & 0xfe) == 18) // 198.18.0.0/15 (Benchmarking)
        || a >= 240 // 240.0.0.0/4 (Reserved / future use)
}

/// Returns `true` if an IPv6 address is non-public / disallowed for untrusted
/// remote endpoints (loopback, unspecified, multicast, ULA, link-local,
/// deprecated site-local, documentation, Teredo, IPv4-mapped, IPv4-compatible,
/// NAT64 well-known prefix, or 6to4 embedding a non-public IPv4).
pub(crate) fn is_non_public_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    // IPv4-mapped (::ffff:0:0/96)
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_non_public_ipv4(mapped);
    }
    let segs = v6.segments();
    // IPv4-compatible (::/96, deprecated RFC 4291)
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        return is_non_public_ipv4(v4);
    }
    // NAT64 well-known prefix (64:ff9b::/96)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | (segs[7] as u32));
        return is_non_public_ipv4(v4);
    }
    // NAT64 local-use prefix (64:ff9b:1::/48, RFC 8215)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // Discard-only prefix (100::/64, RFC 6666)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // 6to4 (2002::/16) — check embedded IPv4
    if segs[0] == 0x2002 {
        let v4 = Ipv4Addr::from(((segs[1] as u32) << 16) | (segs[2] as u32));
        return is_non_public_ipv4(v4);
    }
    // Teredo tunneling (2001:0000::/32)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    // Benchmarking (2001:2::/48, RFC 5180)
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
        return true;
    }
    // ORCHIDv2 (2001:20::/28, RFC 7343)
    if segs[0] == 0x2001 && (segs[1] & 0xfff0) == 0x0020 {
        return true;
    }
    // Unique local (fc00::/7)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Link-local (fe80::/10)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Deprecated site-local (fec0::/10)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Documentation (2001:db8::/32)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    false
}

/// Returns `true` if an IP address is non-public (loopback, private, link-local, etc.).
pub(crate) fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_ipv4(v4),
        IpAddr::V6(v6) => is_non_public_ipv6(v6),
    }
}

/// Returns `true` if a hostname or IP literal targets localhost, internal domains,
/// or any non-public IP address. Strips trailing DNS root dots (`localhost.`) and
/// IPv6 brackets before evaluation.
pub(crate) fn is_disallowed_public_host(host: &str) -> bool {
    let normalized = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if normalized.is_empty()
        || normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized.ends_with(".local")
        || normalized.ends_with(".internal")
    {
        return true;
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return is_non_public_ip(ip);
    }
    false
}

/// Custom `reqwest::dns::Resolve` implementation that validates every resolved
/// socket address at dial time, rejecting any non-public IP to defeat DNS rebinding
/// and alternate numeric IP encodings.
pub(crate) struct PublicIpOnlyResolver;

impl Resolve for PublicIpOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            if is_disallowed_public_host(&host) {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing to connect to disallowed host '{host}'"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{host}'"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                if is_non_public_ip(addr.ip()) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "refusing to connect to non-public IP {} resolved for '{host}'",
                            addr.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Maximum number of idle pooled connections retained per host (F-09).
const DEFAULT_POOL_MAX_IDLE_PER_HOST: usize = 32;

/// Idle timeout before closing pooled keep-alive connections (F-09).
const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Build a hardened `reqwest::Client` with redirects disabled, explicit
/// connect and request timeouts, and bounded idle connection pooling.
/// Suitable for user-configured endpoints (including localhost/LAN development servers).
pub(crate) fn build_http_client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .timeout(timeout)
        .pool_max_idle_per_host(DEFAULT_POOL_MAX_IDLE_PER_HOST)
        .pool_idle_timeout(DEFAULT_POOL_IDLE_TIMEOUT)
        .build()
        .expect("failed to build hardened reqwest HTTP client")
}

/// Build a hardened `reqwest::Client` for untrusted remote endpoints (overlay
/// advertisements, UHRP storage hosts, etc.). Disables redirects, sets connect
/// and request timeouts, bounds idle connection pooling, and installs
/// [`PublicIpOnlyResolver`] to enforce public-IP-only connections at dial time
/// (defeating DNS rebinding).
pub(crate) fn build_public_http_client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .timeout(timeout)
        .pool_max_idle_per_host(DEFAULT_POOL_MAX_IDLE_PER_HOST)
        .pool_idle_timeout(DEFAULT_POOL_IDLE_TIMEOUT)
        .dns_resolver(Arc::new(PublicIpOnlyResolver))
        .build()
        .expect("failed to build public-IP-only reqwest HTTP client")
}

/// Stream an HTTP response body into memory while enforcing a hard `max_bytes`
/// ceiling before and during chunk reads.
pub(crate) async fn read_bounded_bytes(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "response content-length {len} exceeds maximum allowed ({max_bytes} bytes)"
            ));
        }
    }
    let initial_cap = response
        .content_length()
        .and_then(|l| usize::try_from(l).ok())
        .map(|l| l.min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed to read HTTP response body: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "response body exceeds maximum allowed ({max_bytes} bytes)"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Stream an HTTP response body into a UTF-8 string with a hard `max_bytes` ceiling.
pub(crate) async fn read_bounded_text(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<String, String> {
    let bytes = read_bounded_bytes(response, max_bytes).await?;
    String::from_utf8(bytes).map_err(|e| format!("response body is not valid UTF-8: {e}"))
}

/// Read up to `max_bytes` from an error response body for diagnostics without
/// risking unbounded allocation on hostile error payloads.
pub(crate) async fn read_bounded_error_preview(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> String {
    let mut buf = Vec::new();
    while buf.len() < max_bytes {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes - buf.len();
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if chunk.len() > remaining {
                    break;
                }
            }
            _ => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_disallowed_public_host_trailing_dots_and_special_ips() {
        assert!(is_disallowed_public_host("localhost"));
        assert!(is_disallowed_public_host("localhost."));
        assert!(is_disallowed_public_host("LOCALHOST.."));
        assert!(is_disallowed_public_host("sub.localhost."));
        assert!(is_disallowed_public_host("printer.local."));
        assert!(is_disallowed_public_host("metadata.google.internal."));
        assert!(is_disallowed_public_host("127.0.0.1"));
        assert!(is_disallowed_public_host("169.254.169.254"));
        assert!(is_disallowed_public_host("100.64.0.1"));
        assert!(is_disallowed_public_host("198.18.0.1"));
        assert!(is_disallowed_public_host("192.0.0.1"));
        assert!(is_disallowed_public_host("240.0.0.1"));
        assert!(is_disallowed_public_host("[::1]"));
        assert!(is_disallowed_public_host("[::ffff:127.0.0.1]"));
        assert!(is_disallowed_public_host("[::127.0.0.1]"));
        assert!(is_disallowed_public_host("[64:ff9b::10.0.0.1]"));
        assert!(is_disallowed_public_host("[2002:7f00:0001::1]"));
        assert!(is_disallowed_public_host("[2001:0000::1]"));
        assert!(is_disallowed_public_host("[fec0::1]"));
        assert!(is_disallowed_public_host("[fc00::1]"));
        assert!(is_disallowed_public_host("[fe80::1]"));
        assert!(is_disallowed_public_host("[2001:db8::1]"));
        assert!(is_disallowed_public_host("[64:ff9b:1::1]"));
        assert!(is_disallowed_public_host("[100::1]"));
        assert!(is_disallowed_public_host("[2001:2::1]"));
        assert!(is_disallowed_public_host("[2001:20::1]"));

        assert!(!is_disallowed_public_host("overlay.example.com"));
        assert!(!is_disallowed_public_host("1.1.1.1"));
        assert!(!is_disallowed_public_host("[2606:4700:4700::1111]"));
        assert!(!is_disallowed_public_host("[2001:30::1]"));
    }

    #[test]
    fn test_is_non_public_ipv6_special_purpose_ranges() {
        for addr in [
            "64:ff9b:1::1",
            "64:ff9b:1:ffff::1",
            "100::1",
            "100::ffff:ffff:ffff:ffff",
            "2001:2::1",
            "2001:2:0:ffff::1",
            "2001:20::1",
            "2001:2f:ffff::1",
        ] {
            let v6: Ipv6Addr = addr.parse().unwrap();
            assert!(
                is_non_public_ipv6(v6),
                "expected {addr} to be classified as non-public IPv6"
            );
        }
        // Adjacent public ranges must remain permitted.
        for addr in ["2001:2:1::1", "2001:30::1", "100:0:0:1::1"] {
            let v6: Ipv6Addr = addr.parse().unwrap();
            assert!(
                !is_non_public_ipv6(v6),
                "expected {addr} to remain public IPv6"
            );
        }
    }
}
