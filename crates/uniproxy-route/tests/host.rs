use crate::support;

use support::{config, proxy_route, site};
use uniproxy_config::model::PathMatch;
use uniproxy_route::Router;

fn router(hosts: &[&str]) -> Router {
    let sites = hosts
        .iter()
        .map(|h| site(h, vec![proxy_route(PathMatch::Prefix(String::new()), "up")]))
        .collect();
    Router::build(&config(sites))
}

#[test]
fn exact_host_matches() {
    let r = router(&["example.com"]);
    assert!(r.site(b"example.com").is_some());
    assert!(r.site(b"other.com").is_none());
}

#[test]
fn host_lookup_is_ascii_case_insensitive_on_both_sides() {
    let r = router(&["Example.COM"]);
    assert_eq!(r.site(b"example.com"), r.site(b"EXAMPLE.com"));
    assert!(r.site(b"ExAmPlE.CoM").is_some());
}

#[test]
fn port_is_stripped() {
    let r = router(&["example.com"]);
    assert_eq!(r.site(b"example.com:443"), r.site(b"example.com"));
    assert!(r.site(b"example.com:8080").is_some());
    assert!(r.site(b"example.com:").is_some());
}

#[test]
fn ipv6_literal_with_port_is_parsed_and_matches_no_site() {
    let r = router(&["example.com"]);
    assert!(r.site(b"[::1]:443").is_none());
    assert!(r.site(b"[::1]").is_none());
    assert!(r.site(b"[2001:db8::1]:8443").is_none());
}

#[test]
fn bare_multi_colon_host_is_rejected() {
    let r = router(&["example.com"]);
    assert!(r.site(b"::1").is_none());
    assert!(r.site(b"example.com:80:90").is_none());
}

#[test]
fn trailing_dot_is_ignored() {
    let r = router(&["example.com"]);
    assert!(r.site(b"example.com.").is_some());
    assert!(r.site(b"example.com.:443").is_some());
    assert!(r.site(b"example.com..").is_none());
}

#[test]
fn empty_and_dot_only_hosts_do_not_match() {
    let r = router(&["example.com"]);
    assert!(r.site(b"").is_none());
    assert!(r.site(b".").is_none());
    assert!(r.site(b":443").is_none());
}

#[test]
fn host_longer_than_255_bytes_does_not_match() {
    let long = format!("{}.example.com", "a".repeat(250));
    let r = router(&["example.com"]);
    assert_eq!(long.len(), 262);
    assert!(r.site(long.as_bytes()).is_none());
    let ok = format!("{}.example.com", "a".repeat(60));
    let r2 = router(&[ok.as_str()]);
    assert!(r2.site(ok.as_bytes()).is_some());
}

#[test]
fn wildcard_matches_exactly_one_label() {
    let r = router(&["*.example.com"]);
    assert!(r.site(b"a.example.com").is_some());
    assert!(r.site(b"A.Example.COM:443").is_some());
    assert!(r.site(b"a.b.example.com").is_none());
    assert!(r.site(b"example.com").is_none());
}

#[test]
fn wildcard_does_not_match_empty_label() {
    let r = router(&["*.example.com"]);
    assert!(r.site(b".example.com").is_none());
    assert!(r.site(b"a..example.com").is_none());
}

#[test]
fn exact_name_beats_wildcard() {
    let r = Router::build(&config(vec![
        site("*.example.com", vec![proxy_route(PathMatch::Prefix(String::new()), "wild")]),
        site("api.example.com", vec![proxy_route(PathMatch::Prefix(String::new()), "exact")]),
    ]));
    let exact = r.site(b"api.example.com").unwrap();
    let wild = r.site(b"www.example.com").unwrap();
    assert_ne!(exact, wild);
    assert_eq!(r.site_config(exact).host, "api.example.com");
    assert_eq!(r.site_config(wild).host, "*.example.com");
}

#[test]
fn most_specific_wildcard_wins_by_construction() {
    let r = Router::build(&config(vec![
        site("*.example.com", vec![proxy_route(PathMatch::Prefix(String::new()), "a")]),
        site("*.b.example.com", vec![proxy_route(PathMatch::Prefix(String::new()), "b")]),
    ]));
    let x = r.site(b"x.b.example.com").unwrap();
    assert_eq!(r.site_config(x).host, "*.b.example.com");
    let y = r.site(b"x.example.com").unwrap();
    assert_eq!(r.site_config(y).host, "*.example.com");
    assert!(r.site(b"b.example.com").is_some());
    assert_eq!(r.site_config(r.site(b"b.example.com").unwrap()).host, "*.example.com");
}

#[test]
fn exact_host_inside_wildcard_zone_wins_over_wildcard_of_same_label() {
    let r = Router::build(&config(vec![
        site("*.example.com", vec![proxy_route(PathMatch::Prefix(String::new()), "a")]),
        site("a.b.example.com", vec![proxy_route(PathMatch::Prefix(String::new()), "b")]),
    ]));
    let id = r.site(b"a.b.example.com").unwrap();
    assert_eq!(r.site_config(id).host, "a.b.example.com");
}

#[test]
fn wildcard_config_is_stored_lowercase() {
    let r = router(&["*.EXAMPLE.com"]);
    assert!(r.site(b"www.example.com").is_some());
}

#[test]
fn unknown_host_returns_none() {
    let r = router(&["example.com", "*.example.org"]);
    assert!(r.site(b"nope.test").is_none());
    assert!(r.site(b"x.example.net").is_none());
}

#[test]
fn non_ascii_host_does_not_match_ascii_site() {
    let r = router(&["example.com"]);
    assert!(r.site("exämple.com".as_bytes()).is_none());
    assert!(r.site(&[0xff, 0xfe, b'.', b'c']).is_none());
}

#[test]
fn the_star_site_takes_every_host_nobody_else_has() {
    let r = Router::build(&config(vec![
        site("*", vec![proxy_route(PathMatch::Prefix("/".into()), "rest")]),
        site("a.test", vec![proxy_route(PathMatch::Prefix("/".into()), "a")]),
        site("*.b.test", vec![proxy_route(PathMatch::Prefix("/".into()), "b")]),
    ]));
    let index = |h: &str| r.site(h.as_bytes()).map(|s| s.index());
    assert_eq!(index("a.test:8080"), Some(1));
    assert_eq!(index("x.b.test"), Some(2));
    for other in ["other.test", "x.y.b.test", "", "127.0.0.1", "[::1]:80", "::1"] {
        assert_eq!(index(other), Some(0), "{other}");
    }
}

#[test]
fn malformed_hosts_ports_and_brackets_never_match_named_or_wildcard_sites() {
    let r = router(&["example.com", "*.example.com"]);
    for bad in [
        &b"example.com:80@evil.com"[..],
        b"example.com:99999",
        b"example.com:abc",
        b"example.com:443.",
        b"[example.com]",
        b"[example.com]:443",
        b"[not-ipv6]",
        b"intranet/.example.com",
        b"evil.com@.example.com",
        b"a b.example.com",
        b"a\r\n.example.com",
        b"a?b.example.com",
        b"a#b.example.com",
    ] {
        assert_eq!(r.site(bad), None, "must not match: {:?}", String::from_utf8_lossy(bad));
    }
}

/// A request sees the sites of the address that it has come to, whatever host it names.
#[test]
fn the_sites_of_one_address_are_not_found_from_another() {
    use uniproxy_route::Scope;
    let text = "listen: { more: { x: \":81\", y: \":82\" } }\nsites:\n  a.test: { to: \"h:1\" }\n  \"*.b.test\": { to: \"h:1\" }\n  \"a.test@x\": { to: \"h:1\" }\n  \"c.test@x\": { to: \"h:1\" }\n  \"*@y\": { to: \"h:1\" }\n";
    let r = Router::build(&uniproxy_config::from_yaml(text, "t.yaml").unwrap());
    let key = |scope, host: &str| r.site_in(scope, host.as_bytes()).map(|id| r.site_config(id).key().into_owned());
    let (main, x, y) = (Scope::MAIN, Scope::more(0), Scope::more(1));
    for (host, of_main, of_x) in [
        ("a.test", Some("a.test"), Some("a.test@x")),
        ("A.TEST.:80", Some("a.test"), Some("a.test@x")),
        ("c.test", None, Some("c.test@x")),
        ("c.test@x", None, None),
        ("z.b.test", Some("*.b.test"), None),
        ("", None, None),
    ] {
        assert_eq!((key(main, host).as_deref(), key(x, host).as_deref(), key(y, host).as_deref()), (of_main, of_x, Some("*@y")), "{host}");
    }
    assert_eq!(r.site(b"c.test"), None);
}
