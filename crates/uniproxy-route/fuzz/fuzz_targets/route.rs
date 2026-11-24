#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uniproxy_config::from_yaml;
use uniproxy_route::{HeaderLookup, RequestView, Router, is_suspicious_path};

/// Shipped example config: exact sites, a wildcard site, routes with paths and headers.
const CONFIG: &str = include_str!("../../../uniproxy-config/examples/full.yaml");

fn router() -> &'static Router {
    static ROUTER: OnceLock<Router> = OnceLock::new();
    ROUTER.get_or_init(|| {
        let config = from_yaml(CONFIG, "full.yaml").expect("the example config must load");
        Router::build(&config)
    })
}

struct NoHeaders;

impl HeaderLookup for NoHeaders {
    fn get(&self, _name: &[u8]) -> Option<&[u8]> {
        None
    }
}

// Input layout: `host \n path`. Without a newline the whole input is the host and the path is "/".
fuzz_target!(|data: &[u8]| {
    let (host, path) = match data.iter().position(|&b| b == b'\n') {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &b"/"[..]),
    };
    let router = router();

    let _ = is_suspicious_path(path);
    let site = router.site(host);

    // Host matching ignores ASCII case.
    assert_eq!(router.site(&host.to_ascii_uppercase()), site, "case changes the site");

    // For a plain name (no colon, no brackets), a port does not change the site. Only one
    // trailing dot is removed, so a dot is added only to a name that does not already end
    // with one. Bracketed hosts are IPv6 literals and need their own rules, so they are skipped.
    if !host.iter().any(|&b| b == b':' || b == b'[' || b == b']') {
        let mut with_port = host.to_vec();
        with_port.extend_from_slice(b":443");
        assert_eq!(router.site(&with_port), site, "port changes the site");
        if !host.ends_with(b".") {
            let mut with_dot = host.to_vec();
            with_dot.push(b'.');
            assert_eq!(router.site(&with_dot), site, "trailing dot changes the site");
        }
    }

    if let Some(site) = site {
        let (path_only, query) = match path.iter().position(|&b| b == b'?') {
            Some(q) => (&path[..q], &path[q + 1..]),
            None => (path, &b""[..]),
        };
        let req = RequestView {
            method: b"GET",
            path: path_only,
            query,
            headers: &NoHeaders,
        };
        let route = router.route(site, &req);
        if is_suspicious_path(path_only) {
            assert!(route.is_none(), "suspicious path was routed");
        }
        if let Some(route) = route {
            assert!(route.index() < router.route_count(), "route id out of range");
            assert_eq!(router.site_of(route), site, "route belongs to another site");
        }
    }
});
