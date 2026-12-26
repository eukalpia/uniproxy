//! `hash-type` и `hash-balance-factor` переходят в `hash` маршрута.

use crate::common;
use common::*;
use uniproxy_config::model::*;

/// Фронтенд с одним хостом и бэкенд с заданными строками (как в directives.rs).
fn http_site(backend_extra: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend_extra}\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn consistent_without_function_implies_sdbm_and_avalanche_as_haproxy() {
    let (cfg, _) = ok(&http_site("    balance source\n    hash-type consistent\n"));
    let h = only_proxy(&cfg, "a.example.com").hash;
    assert_eq!(h.method, HashMethod::Consistent);
    assert_eq!(h.function, HashFunction::Sdbm);
    assert!(h.avalanche);
    assert_eq!(h.balance_factor, None);
}

#[test]
fn map_based_with_function_and_modifier() {
    let (cfg, _) = ok(&http_site("    balance uri\n    hash-type map-based djb2 avalanche\n"));
    let h = only_proxy(&cfg, "a.example.com").hash;
    assert_eq!(h.method, HashMethod::MapBased);
    assert_eq!(h.function, HashFunction::Djb2);
    assert!(h.avalanche);
}

#[test]
fn map_based_without_function_is_plain_sdbm() {
    let (cfg, _) = ok(&http_site("    balance source\n    hash-type map-based\n"));
    let h = only_proxy(&cfg, "a.example.com").hash;
    assert_eq!(h.method, HashMethod::MapBased);
    assert_eq!(h.function, HashFunction::Sdbm);
    assert!(!h.avalanche);
}

#[test]
fn balance_factor_combines_with_hash_type() {
    let (cfg, _) = ok(&http_site("    balance source\n    hash-type consistent\n    hash-balance-factor 150\n"));
    let h = only_proxy(&cfg, "a.example.com").hash;
    assert_eq!(h.method, HashMethod::Consistent);
    assert_eq!(h.balance_factor, Some(150));
}

#[test]
fn balance_factor_zero_is_off_and_1_to_100_is_an_error() {
    let (cfg, _) = ok(&http_site("    balance source\n    hash-balance-factor 0\n"));
    assert_eq!(only_proxy(&cfg, "a.example.com").hash.balance_factor, None);

    let d = fail(&http_site("    balance source\n    hash-balance-factor 100\n"));
    assert!(has_error(&d, 9, "hash-balance-factor"), "{d:#?}");
}

#[test]
fn unsupported_hash_type_is_an_error_not_silence() {
    let d = fail(&http_site("    balance source\n    hash-type rendezvous\n"));
    assert!(has_error(&d, 9, "hash-type"), "{d:#?}");
    let d = fail(&http_site("    balance source\n    hash-type consistent md5\n"));
    assert!(has_error(&d, 9, "md5"), "{d:#?}");
}

#[test]
fn hash_key_of_the_servers_becomes_the_key_of_the_ring_and_non_stick_is_carried() {
    let src = |first: &str, second: &str| {
        format!(
            "frontend web\n    bind :80\n    mode http\n    default_backend app\nbackend app\n    mode http\n    balance uri\n    hash-type consistent\n    \
             server a 10.0.0.1:80 {first}\n    server b 10.0.0.2:80 {second}\n"
        )
    };
    let (cfg, _) = ok(&src("hash-key addr-port non-stick", "hash-key addr-port no-check-reuse-pool"));
    let proxy = only_proxy(&cfg, "*");
    assert_eq!(proxy.hash.key, uniproxy_config::model::NodeKey::AddrPort);
    assert_eq!(proxy.backends.iter().map(|b| b.non_stick).collect::<Vec<_>>(), [true, false]);
    let d = fail(&src("hash-key id", "hash-key addr"));
    assert!(has_error(&d, 10, "hash-key различается"), "{d:#?}");
    let d = fail(&src("hash-key name", ""));
    assert!(has_error(&d, 9, "hash-key: нужно"), "{d:#?}");
    let (cfg, d) = ok(&src("check-reuse-pool", ""));
    assert!(has_warning(&d, 9, "check-reuse-pool"), "{d:#?}");
    assert_eq!(only_proxy(&cfg, "*").hash.key, uniproxy_config::model::NodeKey::Name);
}

/// HAProxy waits for the server that the hash has chosen; here a full one is stepped over. Who relies on it
/// is told.
#[test]
fn a_hash_with_servers_that_can_be_full_is_warned_about() {
    let warned = |balance: &str, servers: &str, mode: &str| {
        let front = if mode == "http" { "bind :8080\n    acl h hdr(host) -i a.example.com\n    use_backend b if h" } else { "bind :5432\n    default_backend b" };
        let (_, all) = ok(&format!("backend b\n    mode {mode}\n    balance {balance}\n{servers}frontend f\n    mode {mode}\n    {front}\n"));
        all.iter().filter(|d| d.message.contains("следующему по хешу")).map(|d| d.line).collect::<Vec<_>>()
    };
    let limited = "    server a 10.0.0.1:80 maxconn 10\n    server b 10.0.0.2:80\n";
    let free = "    server a 10.0.0.1:80\n    server b 10.0.0.2:80\n";
    for (balance, mode) in [("source", "http"), ("uri", "http"), ("hdr(host)", "http"), ("url_param id", "http"), ("source", "tcp")] {
        assert_eq!(warned(balance, limited, mode), [3], "{balance}, {mode}");
        assert_eq!(warned(balance, free, mode), [0usize; 0], "{balance}, {mode}: nothing can be full");
        assert_eq!(warned(balance, "    server a 10.0.0.1:80 maxconn 10\n", mode), [0usize; 0], "{balance}, {mode}: there is one server");
    }
    assert_eq!(warned("leastconn", limited, "http"), [0usize; 0]);
}
