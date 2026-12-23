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
