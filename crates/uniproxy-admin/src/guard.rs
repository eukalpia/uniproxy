//! Who may ask. The endpoint is plain HTTP, often on a loopback address, so a web page open in the
//! operator's browser must not reach it. Such a page can come in under a name that a DNS server
//! turns into the loopback address (DNS rebinding: the browser sends the name as `Host`), or from
//! another origin (`Origin`, `Sec-Fetch-Site`). `curl` and scripts send neither and name the endpoint
//! by `localhost` or by its address, so they need no setting. Nor does whoever watches an endpoint
//! that is there for other machines, under whatever name they know it.

use std::net::IpAddr;

use crate::request::{Request, What};

/// Whom an endpoint answers.
#[derive(Debug, Clone, Default)]
pub struct HostNames {
    /// What a `Host` header may say besides localhost and IP addresses (`listen.admin.names`).
    pub allowed: Vec<String>,
    /// Other machines can come: `/metrics` and `/healthz` answer to any name.
    pub is_public: bool,
}

/// Why `request` is refused, as the text of the reply; `None`: it may be answered.
pub(crate) fn refusal(request: &Request, names: &HostNames) -> Option<&'static str> {
    if let Some(host) = request.host.as_deref() {
        let is_watched = matches!(&request.what, What::Get(path) if path == b"/metrics" || path == b"/healthz");
        if !(host_allowed(host, &names.allowed) || names.is_public && is_watched) {
            return Some("the endpoint answers to localhost, IP addresses and the names in listen.admin.names only\n");
        }
        if let Some(origin) = request.origin.as_deref()
            && !same_origin(origin, host)
        {
            return Some("cross-origin requests are refused\n");
        }
    } else if request.origin.is_some() {
        // Without a Host header, an Origin cannot be shown to match this endpoint.
        return Some("cross-origin requests are refused\n");
    }
    if let Some(site) = request.fetch_site.as_deref() {
        // A GET that the operator opens from a link on another site shows the page; it changes nothing.
        let link = matches!(request.what, What::Get(_)) && request.fetch_mode.as_deref() == Some(b"navigate");
        if !(site == b"same-origin" || site == b"none" || link) {
            return Some("cross-site requests are refused\n");
        }
    }
    None
}

/// `localhost`, any IP address, and the names of the configuration. A name that a rebinding page
/// can make resolve to the endpoint is not in the list, and an address cannot be rebound.
fn host_allowed(host: &[u8], names: &[String]) -> bool {
    let Ok(text) = std::str::from_utf8(host) else {
        return false;
    };
    let Some(name) = host_name(text) else {
        return false;
    };
    name.eq_ignore_ascii_case("localhost")
        || name.parse::<IpAddr>().is_ok()
        || names.iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// The host of a `Host` value without its port: `[::1]:9090` is `::1`, `localhost:9090` is
/// `localhost`, and a bare address stays as it is. Trailing junk or an invalid port is refused.
fn host_name(text: &str) -> Option<&str> {
    if let Some(rest) = text.strip_prefix('[') {
        let (name, after) = rest.split_once(']')?;
        if !after.is_empty() {
            let port = after.strip_prefix(':')?;
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
        }
        return name.parse::<std::net::Ipv6Addr>().ok().map(|_| name);
    }
    match text.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') => {
            if port.is_empty() || port.parse::<u16>().is_err() {
                return None;
            }
            Some(name)
        }
        Some(_) => None,
        None => Some(text),
    }
}

/// The `Origin` is the scheme and the `Host`: the page is the endpoint itself, not another server
/// on the same machine.
fn same_origin(origin: &[u8], host: &[u8]) -> bool {
    let rest = origin.strip_prefix(b"http://").or_else(|| origin.strip_prefix(b"https://"));
    rest.is_some_and(|rest| rest.eq_ignore_ascii_case(host))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_NAMES: &HostNames = &HostNames { allowed: Vec::new(), is_public: false };

    fn request(what: What, host: Option<&str>, origin: Option<&str>, site: Option<&str>, mode: Option<&str>) -> Request {
        Request {
            what,
            bearer: None,
            host: host.map(|h| h.as_bytes().to_vec()),
            origin: origin.map(|h| h.as_bytes().to_vec()),
            fetch_site: site.map(|h| h.as_bytes().to_vec()),
            fetch_mode: mode.map(|h| h.as_bytes().to_vec()),
        }
    }

    fn post(host: Option<&str>, origin: Option<&str>, site: Option<&str>) -> Request {
        request(What::Commands(String::new()), host, origin, site, None)
    }

    #[test]
    fn curl_and_prometheus_pass_by_name_or_address() {
        for host in ["127.0.0.1:9090", "localhost:9090", "localhost", "[::1]:9090", "10.1.2.3:9090", "[fe80::1]:9090"] {
            assert_eq!(refusal(&post(Some(host), None, None), NO_NAMES), None, "{host}");
        }
    }

    #[test]
    fn a_name_that_a_page_can_rebind_is_refused() {
        for host in ["evil.example:9090", "localhost.evil.example", "127.0.0.1.evil.example:9090", "[::1"] {
            assert!(refusal(&post(Some(host), None, None), NO_NAMES).is_some(), "{host}");
        }
    }

    /// Prometheus asks for the name that its configuration has. Nothing but numbers is given for it.
    #[test]
    fn who_watches_an_endpoint_for_other_machines_may_call_it_as_they_like() {
        let public = HostNames { is_public: true, ..HostNames::default() };
        let get = |path: &str| request(What::Get(path.as_bytes().to_vec()), Some("proxy.internal:9090"), None, None, None);
        for (path, open) in [("/metrics", true), ("/healthz", true), ("/ui", false), ("/stats.json", false)] {
            assert_eq!(refusal(&get(path), &public).is_none(), open, "{path}");
            assert!(refusal(&get(path), NO_NAMES).is_some(), "{path}");
        }
        assert!(refusal(&post(Some("proxy.internal:9090"), None, None), &public).is_some());
    }

    #[test]
    fn a_page_from_another_origin_is_refused_even_on_loopback() {
        assert!(refusal(&post(Some("127.0.0.1:9090"), Some("http://127.0.0.1:8000"), None), NO_NAMES).is_some());
        assert!(refusal(&post(Some("localhost:9090"), Some("null"), None), NO_NAMES).is_some());
        assert!(refusal(&post(Some("127.0.0.1:9090"), None, Some("cross-site")), NO_NAMES).is_some());
        assert!(refusal(&post(Some("127.0.0.1:9090"), None, Some("same-site")), NO_NAMES).is_some());
    }

    #[test]
    fn the_dashboard_itself_works() {
        assert_eq!(refusal(&post(Some("localhost:9090"), Some("http://localhost:9090"), Some("same-origin")), NO_NAMES), None);
        assert_eq!(refusal(&post(Some("10.1.2.3:9090"), Some("http://10.1.2.3:9090"), None), NO_NAMES), None);
        let open = request(What::Get(b"/ui".to_vec()), Some("127.0.0.1:9090"), None, Some("none"), Some("navigate"));
        assert_eq!(refusal(&open, NO_NAMES), None);
    }

    #[test]
    fn a_cross_site_post_is_refused_even_as_a_navigation() {
        let form = request(What::Commands(String::new()), Some("127.0.0.1:9090"), None, Some("cross-site"), Some("navigate"));
        assert!(refusal(&form, NO_NAMES).is_some());
        let link = request(What::Get(b"/ui".to_vec()), Some("127.0.0.1:9090"), None, Some("cross-site"), Some("navigate"));
        assert_eq!(refusal(&link, NO_NAMES), None);
        let script = request(What::Get(b"/stats.json".to_vec()), Some("127.0.0.1:9090"), None, Some("cross-site"), Some("no-cors"));
        assert!(refusal(&script, NO_NAMES).is_some());
    }

    #[test]
    fn a_name_of_the_configuration_is_let_in_and_another_is_not() {
        let names = HostNames { allowed: vec!["admin.example.com".to_string()], is_public: false };
        let with = |host: &str| refusal(&post(Some(host), None, None), &names);
        assert_eq!(with("admin.example.com:9090"), None);
        assert_eq!(with("ADMIN.example.COM"), None);
        assert!(with("other.example.com:9090").is_some());
        assert!(with("admin.example.com.evil.example").is_some());
    }

    #[test]
    fn an_origin_with_a_configured_name_passes_for_a_request_with_that_host() {
        let names = HostNames { allowed: vec!["admin.example.com".to_string()], is_public: false };
        let same = post(Some("admin.example.com:9090"), Some("http://admin.example.com:9090"), Some("same-origin"));
        assert_eq!(refusal(&same, &names), None);
        // The same name of another origin still does not pass.
        let other = post(Some("admin.example.com:9090"), Some("http://evil.example"), None);
        assert!(refusal(&other, &names).is_some());
    }

    #[test]
    fn missing_host_still_enforces_origin_and_fetch_site_and_rejects_malformed_hosts() {
        // Without a Host header, browser headers still cannot slip through.
        assert!(refusal(&post(None, Some("http://evil.example"), None), NO_NAMES).is_some());
        assert!(refusal(&post(None, None, Some("cross-site")), NO_NAMES).is_some());
        // Malformed bracketed IPv6 or port forms are not accepted as valid loopback hosts.
        for bad in ["[::1]evil.example", "[::1]:abc", "[localhost]:9090", "localhost:", "127.0.0.1:80:80", "127.0.0.1:99999"] {
            assert!(refusal(&post(Some(bad), None, None), NO_NAMES).is_some(), "{bad}");
        }
    }
}
