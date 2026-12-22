//! What a server's address and its keys say about TLS and HTTP/2, and which check it gets.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn proxy(to: &str, more: &str) -> Proxy {
    let src = format!("sites:\n  a.test:\n    to: [{to}]\n{more}");
    let c = from_yaml(&src, "t.yaml").unwrap_or_else(|e| panic!("{src}\n{e:?}"));
    match c.sites[0].routes[0].action.clone() {
        Action::Proxy(p) => p,
        other => panic!("{other:?}"),
    }
}

/// `(tls, http2, address)` of the only server.
fn server(to: &str) -> (bool, bool, String) {
    let p = proxy(to, "");
    let b = &p.backends[0];
    (b.tls, b.http2, format!("{:?}", b.addr))
}

#[test]
fn the_scheme_says_tls_http2_and_the_port() {
    let plain = |to: &str| server(to).2;
    for (to, tls, http2, same_as) in [
        ("\"app:8080\"", false, false, "\"app:8080\""),
        ("\"http://app\"", false, false, "\"app:80\""),
        ("\"https://app\"", true, false, "\"app:443\""),
        ("\"h2://app\"", true, true, "\"app:443\""),
        ("\"h2c://app\"", false, true, "\"app:80\""),
        ("\"h2c://app:50051/\"", false, true, "\"app:50051\""),
        ("\"h2://[::1]\"", true, true, "\"[::1]:443\""),
        ("\"h2://[::1]:9000\"", true, true, "\"[::1]:9000\""),
    ] {
        assert_eq!(server(to), (tls, http2, plain(same_as)), "{to}");
    }
}

#[test]
fn the_keys_add_to_the_scheme() {
    let of = |to| {
        let (tls, http2, _) = server(to);
        (tls, http2)
    };
    assert_eq!(of("{addr: \"app:1\", http2: true}"), (false, true));
    assert_eq!(of("{addr: \"app:1\", http2: true, tls: true}"), (true, true));
    assert_eq!(of("{addr: \"https://app\", http2: true}"), (true, true));
    assert_eq!(of("{addr: \"h2://app\"}"), (true, true));
    assert_eq!(of("{addr: \"app:1\", http2: false}"), (false, false));
}

/// `GET /` over HTTP/1.1 would take a gRPC server out of service.
#[test]
fn servers_with_http2_are_checked_with_a_connection_unless_the_check_is_named() {
    let kind = |to: &str, more: &str| proxy(to, more).health.kind;
    assert_eq!(kind("\"app:1\"", ""), CheckKind::Http);
    assert_eq!(kind("\"h2c://app:1\"", ""), CheckKind::Tcp);
    assert_eq!(kind("\"app:1\", \"h2c://b:1\"", ""), CheckKind::Tcp);
    let p = proxy("\"h2c://app:1\"", "    health: {every: 7s}\n");
    assert_eq!((p.health.kind.clone(), p.health.every.as_secs()), (CheckKind::Tcp, 7));
    let p = proxy("\"h2c://app:1\"", "    health: {path: /up}\n");
    assert_eq!((p.health.kind.clone(), p.health.path.as_deref()), (CheckKind::Http, Some("/up")));
}
