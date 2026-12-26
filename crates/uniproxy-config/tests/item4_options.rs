//! Route options: `allbackups`, `prefer_last_server`, `fullconn`, `pool_max_conn`,
//! `pool_purge_delay`, and the backend `minconn`.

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

const BASE: &str = "sites:\n  a.test:\n    to: [10.0.0.1:8080]\n";

#[test]
fn defaults_are_haproxy_defaults() {
    let p = proxy(&load(BASE)).clone();
    assert!(!p.allbackups && !p.prefer_last_server);
    assert_eq!(p.fullconn, None);
    assert_eq!(p.pool_max_conn, None, "unlimited idle connections");
    assert_eq!(p.pool_purge_delay, None, "the server's keep-alive age applies");
}

#[test]
fn options_are_read() {
    let c = load(&format!(
        "{BASE}    allbackups: true\n    prefer_last_server: true\n    fullconn: 200\n    pool_max_conn: 4\n    pool_purge_delay: 30s\n"
    ));
    let p = proxy(&c);
    assert!(p.allbackups && p.prefer_last_server);
    assert_eq!(p.fullconn, Some(200));
    assert_eq!(p.pool_max_conn, Some(4));
    assert_eq!(p.pool_purge_delay, Some(Duration::from_secs(30)));
}

#[test]
fn pool_max_conn_minus_one_is_unlimited_and_zero_is_none() {
    assert_eq!(proxy(&load(&format!("{BASE}    pool_max_conn: -1\n"))).pool_max_conn, None);
    assert_eq!(proxy(&load(&format!("{BASE}    pool_max_conn: 0\n"))).pool_max_conn, Some(0));
    assert!(!errors(&format!("{BASE}    pool_max_conn: -2\n")).is_empty());
}

#[test]
fn minconn_is_a_backend_option_below_maxconn() {
    let c = load(
        "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        max_connections: 100\n        minconn: 10\n    fullconn: 50\n",
    );
    let p = proxy(&c);
    assert_eq!(p.backends[0].minconn, Some(10));
    let e = errors("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        max_connections: 10\n        minconn: 20\n");
    assert!(e.iter().any(|m| m.contains("minconn")), "{e:?}");
}

/// What a server says itself is stronger than what its route says.
#[test]
fn a_server_has_its_own_limits_of_idle_connections() {
    let of = |keys: &str| load(&format!("sites:\n  a.test:\n    pool_max_conn: 4\n    to: [{{addr: \"10.0.0.1:80\"{keys}}}]\n"));
    let server = |keys: &str| {
        let b = proxy(&of(keys)).backends[0].clone();
        (b.pool_max_conn, b.pool_purge_delay)
    };
    assert_eq!(server(""), (None, None));
    assert_eq!(server(", pool_max_conn: -1"), (Some(None), None));
    assert_eq!(server(", pool_max_conn: 2, pool_purge_delay: 3s"), (Some(Some(2)), Some(std::time::Duration::from_secs(3))));
    let e = errors("sites:\n  a.test:\n    to: [{addr: \"10.0.0.1:80\", pool_max_conn: few}]\n");
    assert!(format!("{e:?}").contains("pool_max_conn"), "{e:?}");
}
