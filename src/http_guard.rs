use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::types::SandboxLimits;
use crate::{CoreError, Result};

const MAX_REDIRECTS: usize = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequest {
    #[serde(default = "default_method")]
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

fn default_method() -> String {
    "GET".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
}

/// Outbound HTTP policy & SSRF guard for sandboxed plugins.
#[derive(Debug, Clone, Default)]
pub struct HttpGuard;

impl HttpGuard {
    pub fn new() -> Self {
        Self
    }

    /// Execute an outbound HTTP request enforcing allowlist, wildcard gating, SSRF blocking,
    /// timeout, and response body byte limit.
    pub async fn execute(
        &self,
        req: HttpRequest,
        allowed_domains: &[String],
        wildcard_approved: bool,
        limits: SandboxLimits,
    ) -> Result<HttpResponse> {
        if allowed_domains.is_empty() {
            return Err(CoreError::HttpBlocked(
                "plugin has no declared HTTP domain permissions".into(),
            ));
        }

        let method = reqwest::Method::from_bytes(req.method.trim().to_ascii_uppercase().as_bytes())
            .map_err(|_| CoreError::HttpRequest(format!("invalid HTTP method '{}'", req.method)))?;

        let mut current_url = req.url.clone();
        let mut current_method = method;
        let mut current_body = req.body.clone();

        for redirect_hop in 0..=MAX_REDIRECTS {
            let (parsed_url, host, resolved_addrs) =
                validate_and_resolve_url(&current_url, allowed_domains, wildcard_approved).await?;

            let client = reqwest::Client::builder()
                .timeout(Duration::from_millis(limits.http_timeout_ms))
                .redirect(reqwest::redirect::Policy::none())
                .resolve_to_addrs(&host, &resolved_addrs)
                .build()
                .map_err(|e| CoreError::HttpRequest(format!("failed to build HTTP client: {e}")))?;

            let mut builder = client.request(current_method.clone(), parsed_url.clone());
            for (k, v) in &req.headers {
                builder = builder.header(k, v);
            }
            if let Some(body) = &current_body {
                builder = builder.body(body.clone());
            }

            let mut resp = builder
                .send()
                .await
                .map_err(|e| CoreError::HttpRequest(format!("HTTP request failed: {e}")))?;

            let status = resp.status();
            if status.is_redirection() {
                if redirect_hop == MAX_REDIRECTS {
                    return Err(CoreError::HttpBlocked(format!(
                        "too many redirects (max {MAX_REDIRECTS})"
                    )));
                }
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        CoreError::HttpRequest("redirect response missing Location header".into())
                    })?;
                let next_url = parsed_url
                    .join(loc)
                    .map_err(|e| CoreError::HttpBlocked(format!("invalid redirect URL: {e}")))?;
                current_url = next_url.to_string();
                if status == reqwest::StatusCode::SEE_OTHER
                    || ((status == reqwest::StatusCode::MOVED_PERMANENTLY
                        || status == reqwest::StatusCode::FOUND)
                        && current_method == reqwest::Method::POST)
                {
                    current_method = reqwest::Method::GET;
                    current_body = None;
                }
                continue;
            }

            // Enforce Content-Length hint early if present.
            if let Some(len) = resp.content_length()
                && len as usize > limits.http_max_bytes
            {
                return Err(CoreError::HttpBlocked(format!(
                    "response body exceeds {} byte limit",
                    limits.http_max_bytes
                )));
            }

            let mut headers = HashMap::new();
            for (k, v) in resp.headers() {
                if let Ok(val) = v.to_str() {
                    headers.insert(k.as_str().to_string(), val.to_string());
                }
            }

            // Stream chunks with strict byte cap.
            let mut buf = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| CoreError::HttpRequest(format!("failed reading response body: {e}")))?
            {
                if buf.len().saturating_add(chunk.len()) > limits.http_max_bytes {
                    return Err(CoreError::HttpBlocked(format!(
                        "response body exceeds {} byte limit",
                        limits.http_max_bytes
                    )));
                }
                buf.extend_from_slice(&chunk);
            }

            let body = String::from_utf8_lossy(&buf).into_owned();
            return Ok(HttpResponse {
                status: status.as_u16(),
                headers,
                body,
            });
        }

        Err(CoreError::HttpBlocked("redirect loop aborted".into()))
    }
}

/// Validate URL scheme, host allowlist, literal IP SSRF rules, and DNS-resolved IP SSRF rules.
pub async fn validate_and_resolve_url(
    url_str: &str,
    allowed_domains: &[String],
    wildcard_approved: bool,
) -> Result<(Url, String, Vec<SocketAddr>)> {
    let url = Url::parse(url_str)
        .map_err(|e| CoreError::HttpBlocked(format!("invalid URL '{url_str}': {e}")))?;

    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(CoreError::HttpBlocked(format!(
                "URL scheme '{other}' is not allowed (only http/https)"
            )));
        }
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(CoreError::HttpBlocked(
            "URLs with embedded credentials are not allowed".into(),
        ));
    }

    let host_parsed = url
        .host()
        .ok_or_else(|| CoreError::HttpBlocked("URL is missing a host".into()))?;
    let host_str = url
        .host_str()
        .ok_or_else(|| CoreError::HttpBlocked("URL is missing host string".into()))?
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if is_blocked_hostname(&host_str) {
        return Err(CoreError::HttpBlocked(format!(
            "host '{host_str}' is blocked by SSRF policy"
        )));
    }

    check_domain_allowlist(&host_str, allowed_domains, wildcard_approved)?;

    let port = url.port_or_known_default().unwrap_or(80);

    match host_parsed {
        Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            if is_blocked_ip(ip) {
                return Err(CoreError::HttpBlocked(format!(
                    "IP address '{ip}' is blocked by SSRF policy"
                )));
            }
            Ok((url, host_str, vec![SocketAddr::new(ip, port)]))
        }
        Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            if is_blocked_ip(ip) {
                return Err(CoreError::HttpBlocked(format!(
                    "IP address '{ip}' is blocked by SSRF policy"
                )));
            }
            Ok((url, host_str, vec![SocketAddr::new(ip, port)]))
        }
        Host::Domain(_) => {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host_str.as_str(), port))
                .await
                .map_err(|e| {
                    CoreError::HttpRequest(format!("DNS lookup failed for '{host_str}': {e}"))
                })?
                .collect();
            if addrs.is_empty() {
                return Err(CoreError::HttpRequest(format!(
                    "DNS returned no addresses for '{host_str}'"
                )));
            }
            for addr in &addrs {
                if is_blocked_ip(addr.ip()) {
                    return Err(CoreError::HttpBlocked(format!(
                        "host '{host_str}' resolved to blocked private/internal IP '{}'",
                        addr.ip()
                    )));
                }
            }
            Ok((url, host_str, addrs))
        }
    }
}

/// Check whether `host` matches the plugin's declared domain allowlist.
pub fn check_domain_allowlist(
    host: &str,
    allowed_domains: &[String],
    wildcard_approved: bool,
) -> Result<()> {
    let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
    for entry in allowed_domains {
        let pattern = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        if pattern == "*" {
            if wildcard_approved {
                return Ok(());
            }
            return Err(CoreError::HttpBlocked(
                "wildcard HTTP ('*') was not approved by host policy".into(),
            ));
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if host_lc.ends_with(&format!(".{suffix}")) && host_lc.len() > suffix.len() + 1 {
                return Ok(());
            }
        } else if host_lc == pattern {
            return Ok(());
        }
    }
    Err(CoreError::HttpBlocked(format!(
        "domain '{host_lc}' is not in plugin HTTP allowlist"
    )))
}

/// Returns true for local/internal hostnames that must never be contacted by plugins.
pub fn is_blocked_hostname(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h == "metadata.google.internal"
        || h == "metadata.goog"
}

/// Returns true for loopback, RFC1918 private, link-local, metadata, CGNAT, ULA, and reserved IPs.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        // 0.0.0.0/8 ("this network")
        || a == 0
        // 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale / cloud internal)
        || (a == 100 && (64..=127).contains(&b))
        // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 192 && b == 0 && c == 0)
        // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (TEST-NET)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        // 198.18.0.0/15 (benchmarking)
        || (a == 198 && (b == 18 || b == 19))
        // 240.0.0.0/4 (reserved)
        || a >= 240
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique local address fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local unicast fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
        // Site-local deprecated fec0::/10
        || (seg0 & 0xffc0) == 0xfec0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_allowlist_and_wildcard_gating() {
        let allow = vec!["api.weather.com".into(), "*.github.com".into()];
        assert!(check_domain_allowlist("api.weather.com", &allow, false).is_ok());
        assert!(check_domain_allowlist("API.WEATHER.COM", &allow, false).is_ok());
        assert!(check_domain_allowlist("api.github.com", &allow, false).is_ok());
        assert!(check_domain_allowlist("raw.sub.github.com", &allow, false).is_ok());

        // Must not match apex or lookalike suffix
        assert!(check_domain_allowlist("github.com", &allow, false).is_err());
        assert!(check_domain_allowlist("evilgithub.com", &allow, false).is_err());
        assert!(check_domain_allowlist("evil.com", &allow, false).is_err());

        // Wildcard requires policy approval
        let wild = vec!["*".into()];
        assert!(check_domain_allowlist("example.com", &wild, false).is_err());
        assert!(check_domain_allowlist("example.com", &wild, true).is_ok());
    }

    #[test]
    fn ssrf_blocks_private_loopback_link_local_metadata_and_v6() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected IP {s} to be blocked");
        }

        let allowed = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:2800:220:1::"];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected public IP {s} to be allowed");
        }
    }

    #[tokio::test]
    async fn url_validation_rejects_localhost_private_ips_and_bad_schemes() {
        let wild = vec!["*".into()];
        assert!(
            validate_and_resolve_url("http://localhost:8080/admin", &wild, true)
                .await
                .is_err()
        );
        assert!(
            validate_and_resolve_url("http://127.0.0.1/secret", &wild, true)
                .await
                .is_err()
        );
        assert!(
            validate_and_resolve_url("http://169.254.169.254/latest/meta-data/", &wild, true)
                .await
                .is_err()
        );
        assert!(
            validate_and_resolve_url("http://[::1]:3000/internal", &wild, true)
                .await
                .is_err()
        );
        assert!(
            validate_and_resolve_url("http://metadata.google.internal/", &wild, true)
                .await
                .is_err()
        );
        assert!(
            validate_and_resolve_url("file:///etc/passwd", &wild, true)
                .await
                .is_err()
        );
        assert!(
            validate_and_resolve_url("https://user:pass@93.184.216.34/", &wild, true)
                .await
                .is_err()
        );
        // Public literal IP passes when wildcard is approved.
        assert!(
            validate_and_resolve_url("https://1.1.1.1/dns-query", &wild, true)
                .await
                .is_ok()
        );
    }
}
