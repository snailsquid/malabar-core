use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::types::SandboxLimits;
use crate::{CoreError, Result};

const MAX_REDIRECTS: usize = 3;

const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "keep-alive",
    "upgrade",
    "te",
];

const SENSITIVE_REDIRECT_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
];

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

#[derive(Debug, Clone)]
struct PinnedResolver {
    expected_host: String,
    addrs: Vec<SocketAddr>,
}

impl Resolve for PinnedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let matched = name.as_str().eq_ignore_ascii_case(&self.expected_host);
        let addrs = self.addrs.clone();
        let expected = self.expected_host.clone();
        let actual = name.as_str().to_string();
        Box::pin(async move {
            if !matched {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "fail-closed DNS resolver refused unexpected host '{actual}' (expected '{expected}')"
                    ),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct HttpGuard;

impl HttpGuard {
    pub fn new() -> Self {
        Self
    }

    pub async fn execute(
        &self,
        req: HttpRequest,
        allowed_domains: &[String],
        wildcard_approved: bool,
        limits: SandboxLimits,
    ) -> Result<HttpResponse> {
        let total_timeout = Duration::from_millis(limits.http_timeout_ms.max(1));
        let deadline = Instant::now() + total_timeout;
        tokio::time::timeout(
            total_timeout,
            self.execute_inner(req, allowed_domains, wildcard_approved, limits, deadline),
        )
        .await
        .map_err(|_| {
            CoreError::HttpRequest(format!(
                "HTTP request timed out after {}ms",
                limits.http_timeout_ms
            ))
        })?
    }

    async fn execute_inner(
        &self,
        req: HttpRequest,
        allowed_domains: &[String],
        wildcard_approved: bool,
        limits: SandboxLimits,
        deadline: Instant,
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
        let mut current_headers = sanitize_request_headers(&req.headers);
        let mut prev_origin: Option<(String, String, u16)> = None;

        for redirect_hop in 0..=MAX_REDIRECTS {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(CoreError::HttpRequest(format!(
                    "HTTP request timed out after {}ms",
                    limits.http_timeout_ms
                )));
            }

            let (parsed_url, host, resolved_addrs) =
                validate_and_resolve_url(&current_url, allowed_domains, wildcard_approved).await?;

            let origin = url_origin(&parsed_url, &host);
            if let Some(prev) = &prev_origin
                && prev != &origin
            {
                strip_sensitive_headers(&mut current_headers);
            }
            prev_origin = Some(origin);

            let resolver = Arc::new(PinnedResolver {
                expected_host: host.clone(),
                addrs: resolved_addrs,
            });

            let client = reqwest::Client::builder()
                .timeout(remaining)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .dns_resolver(resolver)
                .build()
                .map_err(|e| CoreError::HttpRequest(format!("failed to build HTTP client: {e}")))?;

            let mut builder = client.request(current_method.clone(), parsed_url.clone());
            for (k, v) in &current_headers {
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
            if is_followable_redirect(status) {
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
                    strip_body_headers(&mut current_headers);
                }
                continue;
            }

            if let Some(len) = resp.content_length()
                && len > limits.http_max_bytes as u64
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

fn is_followable_redirect(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::MOVED_PERMANENTLY
            | reqwest::StatusCode::FOUND
            | reqwest::StatusCode::SEE_OTHER
            | reqwest::StatusCode::TEMPORARY_REDIRECT
            | reqwest::StatusCode::PERMANENT_REDIRECT
    )
}

fn sanitize_request_headers(headers: &HashMap<String, String>) -> HashMap<String, String> {
    headers
        .iter()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            !FORBIDDEN_REQUEST_HEADERS.contains(&lower.as_str())
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn strip_sensitive_headers(headers: &mut HashMap<String, String>) {
    headers.retain(|k, _| {
        let lower = k.to_ascii_lowercase();
        !SENSITIVE_REDIRECT_HEADERS.contains(&lower.as_str())
    });
}

fn strip_body_headers(headers: &mut HashMap<String, String>) {
    headers.retain(|k, _| {
        let lower = k.to_ascii_lowercase();
        lower != "content-type" && lower != "content-length"
    });
}

fn url_origin(url: &Url, normalized_host: &str) -> (String, String, u16) {
    (
        url.scheme().to_ascii_lowercase(),
        normalized_host.to_string(),
        url.port_or_known_default().unwrap_or(80),
    )
}

pub async fn validate_and_resolve_url(
    url_str: &str,
    allowed_domains: &[String],
    wildcard_approved: bool,
) -> Result<(Url, String, Vec<SocketAddr>)> {
    let mut url = Url::parse(url_str)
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

    let raw_host = url
        .host_str()
        .ok_or_else(|| CoreError::HttpBlocked("URL is missing host string".into()))?
        .to_string();

    if raw_host.ends_with('.') {
        let trimmed = raw_host.trim_end_matches('.');
        if trimmed.is_empty() {
            return Err(CoreError::HttpBlocked("URL host is empty".into()));
        }
        url.set_host(Some(trimmed))
            .map_err(|e| CoreError::HttpBlocked(format!("invalid normalized host: {e}")))?;
    }

    let host_parsed = url
        .host()
        .ok_or_else(|| CoreError::HttpBlocked("URL is missing a host".into()))?;
    let host_str = url
        .host_str()
        .ok_or_else(|| CoreError::HttpBlocked("URL is missing host string".into()))?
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

pub fn check_domain_allowlist(
    host: &str,
    allowed_domains: &[String],
    wildcard_approved: bool,
) -> Result<()> {
    let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
    let mut saw_unapproved_wildcard = false;

    for entry in allowed_domains {
        let pattern = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        if pattern == "*" {
            if wildcard_approved {
                return Ok(());
            }
            saw_unapproved_wildcard = true;
            continue;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            if !suffix.is_empty()
                && host_lc.ends_with(&format!(".{suffix}"))
                && host_lc.len() > suffix.len() + 1
            {
                return Ok(());
            }
        } else if host_lc == pattern {
            return Ok(());
        }
    }

    if saw_unapproved_wildcard {
        return Err(CoreError::HttpBlocked(
            "wildcard HTTP ('*') was not approved by host policy".into(),
        ));
    }

    Err(CoreError::HttpBlocked(format!(
        "domain '{host_lc}' is not in plugin HTTP allowlist"
    )))
}

pub fn is_blocked_hostname(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h == "metadata.google.internal"
        || h == "metadata.goog"
}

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
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let segs = ip.segments();
    let [s0, s1, s2, s3, s4, s5, _, _] = segs;
    let is_ipv4_compatible = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
    let is_ipv4_translated = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0xffff && s5 == 0;
    let is_nat64_well_known =
        s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
    let is_nat64_local = s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001;
    let is_6to4 = s0 == 0x2002;
    let is_teredo = s0 == 0x2001 && s1 == 0x0000;
    let is_discard = s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0;
    let is_documentation = s0 == 0x2001 && s1 == 0x0db8;
    let is_benchmarking = s0 == 0x2001 && s1 == 0x0002 && s2 == 0;
    let is_orchid = s0 == 0x2001 && ((s1 & 0xfff0) == 0x0010 || (s1 & 0xfff0) == 0x0020);

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s0 & 0xfe00) == 0xfc00
        || (s0 & 0xffc0) == 0xfe80
        || (s0 & 0xffc0) == 0xfec0
        || is_ipv4_compatible
        || is_ipv4_translated
        || is_nat64_well_known
        || is_nat64_local
        || is_6to4
        || is_teredo
        || is_discard
        || is_documentation
        || is_benchmarking
        || is_orchid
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

        assert!(check_domain_allowlist("github.com", &allow, false).is_err());
        assert!(check_domain_allowlist("evilgithub.com", &allow, false).is_err());
        assert!(check_domain_allowlist("evil.com", &allow, false).is_err());

        let wild = vec!["*".into()];
        assert!(check_domain_allowlist("example.com", &wild, false).is_err());
        assert!(check_domain_allowlist("example.com", &wild, true).is_ok());

        let mixed = vec!["*".into(), "api.weather.com".into()];
        assert!(check_domain_allowlist("api.weather.com", &mixed, false).is_ok());
        assert!(check_domain_allowlist("other.example.com", &mixed, false).is_err());
    }

    #[test]
    fn ssrf_blocks_private_loopback_link_local_metadata_and_v6_transition_ranges() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.88.99.1",
            "0.0.0.0",
            "::1",
            "::",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
            "::ffff:0:127.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "2001:0000::1",
            "100::1",
            "2001:db8::1",
            "2001:2::1",
            "2001:20::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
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

    #[test]
    fn header_sanitization_and_cross_origin_redirect_stripping() {
        let mut raw = HashMap::new();
        raw.insert("Host".into(), "evil.internal".into());
        raw.insert("Content-Length".into(), "999".into());
        raw.insert("Transfer-Encoding".into(), "chunked".into());
        raw.insert("Authorization".into(), "Bearer secret".into());
        raw.insert("Cookie".into(), "sid=abc".into());
        raw.insert("Content-Type".into(), "application/json".into());
        raw.insert("X-Custom".into(), "ok".into());

        let mut sanitized = sanitize_request_headers(&raw);
        assert!(!sanitized.contains_key("Host"));
        assert!(!sanitized.contains_key("Content-Length"));
        assert!(!sanitized.contains_key("Transfer-Encoding"));
        assert!(sanitized.contains_key("Authorization"));
        assert!(sanitized.contains_key("X-Custom"));

        strip_sensitive_headers(&mut sanitized);
        assert!(!sanitized.contains_key("Authorization"));
        assert!(!sanitized.contains_key("Cookie"));
        assert!(sanitized.contains_key("X-Custom"));

        strip_body_headers(&mut sanitized);
        assert!(!sanitized.contains_key("Content-Type"));

        assert!(is_followable_redirect(
            reqwest::StatusCode::MOVED_PERMANENTLY
        ));
        assert!(is_followable_redirect(reqwest::StatusCode::FOUND));
        assert!(is_followable_redirect(reqwest::StatusCode::SEE_OTHER));
        assert!(is_followable_redirect(
            reqwest::StatusCode::TEMPORARY_REDIRECT
        ));
        assert!(is_followable_redirect(
            reqwest::StatusCode::PERMANENT_REDIRECT
        ));
        assert!(!is_followable_redirect(reqwest::StatusCode::NOT_MODIFIED));
        assert!(!is_followable_redirect(
            reqwest::StatusCode::MULTIPLE_CHOICES
        ));
    }

    #[tokio::test]
    async fn pinned_resolver_is_fail_closed_for_mismatched_hosts() {
        let resolver = PinnedResolver {
            expected_host: "api.example.com".into(),
            addrs: vec!["93.184.216.34:443".parse().unwrap()],
        };
        let ok = resolver
            .resolve("api.example.com".parse().unwrap())
            .await
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(ok.len(), 1);

        let mismatch = resolver.resolve("api.example.com.".parse().unwrap()).await;
        assert!(mismatch.is_err());
    }

    #[tokio::test]
    async fn url_validation_normalizes_trailing_dot_and_blocks_ssrf() {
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
        let (parsed, host, _) = validate_and_resolve_url("https://1.1.1.1/dns-query", &wild, true)
            .await
            .unwrap();
        assert_eq!(parsed.host_str(), Some("1.1.1.1"));
        assert_eq!(host, "1.1.1.1");

        let mut normalized_check = Url::parse("https://rebind.example.com./path").unwrap();
        normalized_check
            .set_host(Some("rebind.example.com"))
            .unwrap();
        assert_eq!(normalized_check.host_str(), Some("rebind.example.com"));
    }
}
