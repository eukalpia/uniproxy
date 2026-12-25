#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uniproxy_config::from_yaml;
use uniproxy_route::{HeaderLookup, RequestView, Router, is_suspicious_path, plain_path};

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
    fn any(&self, _name: &[u8], _ok: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        false
    }
}

/// Percent-decodes every valid `%XX` once. Other bytes stand.
fn percent_decode(bytes: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// What a lenient server makes of a path: decode `%XX`, cut each segment at its first `;`, join the
/// segments with `/`, merge the slashes. Also returns whether a segment is `.` or `..`.
fn lenient_view(path: &[u8]) -> (Vec<u8>, bool) {
    let decoded = percent_decode(path);
    let mut joined = Vec::with_capacity(decoded.len());
    let mut dots = false;
    for (i, segment) in decoded.split(|&b| b == b'/').enumerate() {
        let cut = segment.iter().position(|&b| b == b';').map_or(segment, |i| &segment[..i]);
        dots |= cut == b"." || cut == b"..";
        if i > 0 {
            joined.push(b'/');
        }
        joined.extend_from_slice(cut);
    }
    let mut out = Vec::with_capacity(joined.len());
    for b in joined {
        if !(b == b'/' && out.last() == Some(&b'/')) {
            out.push(b);
        }
    }
    (out, dots)
}

/// `plain_path` is one spelling: the spelling is decoded again to the view of the lenient server,
/// the spelling of it is itself, and a path with a `.` or `..` segment has none.
fn check_plain(path: &[u8]) {
    let suspicious = is_suspicious_path(path);
    let plain = plain_path(path);
    assert_eq!(suspicious, plain.is_none(), "is_suspicious_path and plain_path disagree on {path:?}");
    let Some(plain) = plain else { return };
    let (view, dots) = lenient_view(path);
    assert!(!dots, "a dot segment was given a spelling: {path:?}");
    assert_eq!(percent_decode(&plain), view, "the spelling does not mean what the server reads: {path:?}");
    let again = plain_path(&plain).expect("a spelling must have a spelling");
    assert_eq!(again.as_ref(), plain.as_ref(), "the spelling of a spelling differs: {path:?}");
}

// Input layout: `host \n path`. Without a newline the whole input is the host and the path is "/".
fuzz_target!(|data: &[u8]| {
    let (host, path) = match data.iter().position(|&b| b == b'\n') {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &b"/"[..]),
    };
    let router = router();

    check_plain(path.split(|&b| b == b'?').next().unwrap_or(path));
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
