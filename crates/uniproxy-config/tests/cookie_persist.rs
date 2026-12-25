//! `cookie:` (persistence), per-server `cookie:` values and `retries` on HTTP routes.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(src: &str) -> Config {
    match from_yaml(src, "config.yaml") {
        Ok(c) => c,
        Err(list) => {
            let lines: Vec<String> = list.iter().map(|e| e.to_string()).collect();
            panic!("expected Ok, got errors:\n{}", lines.join("\n"));
        }
    }
}

fn errors(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => panic!("expected errors for:\n{src}"),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

fn proxy(c: &Config) -> &Proxy {
    match &c.sites[0].routes[0].action {
        Action::Proxy(p) => p,
        other => panic!("expected proxy, got {other:?}"),
    }
}

#[test]
fn cookie_block_defaults_are_off_and_retries_is_three() {
    let c = load("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: SRV }\n");
    let p = proxy(&c);
    let ck = p.cookie.as_ref().expect("cookie persistence");
    assert_eq!(ck.name, "SRV");
    assert!(!ck.indirect && !ck.nocache && !ck.httponly && !ck.secure);
    assert!(ck.domains.is_empty() && ck.attrs.is_empty() && !ck.postonly);
    assert_eq!(ck.maxidle, None);
    assert_eq!(ck.maxlife, None);
    assert_eq!(ck.dynamic_cookie_key, None);
    assert_eq!(p.retries, 3, "HAProxy's default retries");
}

#[test]
fn cookie_block_with_every_option() {
    let c = load(
        "sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie:\n      name: SRV\n      mode: insert\n      indirect: true\n      nocache: true\n      httponly: true\n      secure: true\n      domain: .example.com\n      maxidle: 30m\n      maxlife: 8h\n",
    );
    let ck = proxy(&c).cookie.clone().unwrap();
    assert!(ck.indirect && ck.nocache && ck.httponly && ck.secure);
    assert_eq!(ck.domains, [".example.com"]);
    assert_eq!(ck.maxidle, Some(Duration::from_secs(1800)));
    assert_eq!(ck.maxlife, Some(Duration::from_secs(8 * 3600)));
}

#[test]
fn cookie_domains_attrs_and_postonly_are_read() {
    let c = load("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: SRV, postonly: true, domain: [a.test, B.test], attrs: [\"SameSite=Lax\"] }\n");
    let ck = proxy(&c).cookie.clone().unwrap();
    assert!(ck.postonly);
    assert_eq!(ck.domains, ["a.test", "b.test"]);
    assert_eq!(ck.attrs, ["SameSite=Lax"]);
}

#[test]
fn a_cookie_attr_with_a_semicolon_is_an_error() {
    let r = uniproxy_config::from_yaml("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: SRV, attrs: [\"a;b\"] }\n", "t.yaml");
    assert!(r.is_err(), "a ; in an attribute would end it early");
}

#[test]
fn dynamic_cookies_need_a_key_and_carry_it() {
    let c = load(
        "sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: SRV, dynamic: true, dynamic_cookie_key: k3y }\n",
    );
    assert_eq!(proxy(&c).cookie.as_ref().unwrap().dynamic_cookie_key.as_deref(), Some("k3y"));
    let e = errors("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: SRV, dynamic: true }\n");
    assert!(e.iter().any(|m| m.contains("dynamic_cookie_key")), "{e:?}");
}

#[test]
fn server_cookie_value_is_read_from_the_backend_map() {
    let c = load(
        "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        cookie: s1\n      - 10.0.0.2:8080\n    cookie: { name: SRV }\n",
    );
    let p = proxy(&c);
    assert_eq!(p.backends[0].cookie, ServerCookie::Named("s1".into()));
    assert_eq!(p.backends[1].cookie, ServerCookie::Derived);
}

#[test]
fn retries_is_read_and_bounded() {
    let c = load("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    retries: 5\n");
    assert_eq!(proxy(&c).retries, 5);
    let e = errors("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    retries: 11\n");
    assert!(e.iter().any(|m| m.contains("retries")), "{e:?}");
}

#[test]
fn unsupported_modes_and_bad_values_are_config_errors() {
    for yaml in [
        "sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: \"S R V\" }\n",
        "sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: SRV, domain: \"a;b\" }\n",
        "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        cookie: \"a|b\"\n    cookie: { name: SRV }\n",
        "sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: SRV, maxidle: 0s }\n",
    ] {
        assert!(!errors(yaml).is_empty(), "accepted: {yaml}");
    }
}

#[test]
fn rewrite_and_prefix_modes_are_read() {
    let r = load("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: SRV, mode: rewrite }\n");
    assert_eq!(proxy(&r).cookie.as_ref().unwrap().mode, CookieMode::Rewrite);
    let p = load("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: JSESSIONID, mode: prefix }\n");
    assert_eq!(proxy(&p).cookie.as_ref().unwrap().mode, CookieMode::Prefix);
}

#[test]
fn preserve_is_read_and_needs_insert() {
    let c = load("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: SRV, preserve: true }\n");
    assert!(proxy(&c).cookie.as_ref().unwrap().preserve);
    assert!(!errors("sites:\n  a.test:\n    to: [10.0.0.1:8080]\n    cookie: { name: SRV, mode: prefix, preserve: true }\n").is_empty());
}
