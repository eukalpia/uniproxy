//! Наследование `defaults`: анонимные и именованные секции, `from`, сброс настроек.

use crate::common;
use common::*;
use std::time::Duration;
use uniproxy_config::model::*;

#[test]
fn timeout_in_defaults_applies_to_backends() {
    let src = "defaults\n\
               \x20   mode http\n\
               \x20   timeout connect 4s\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(
        only_proxy(&cfg, "a.example.com").timeouts.connect,
        Duration::from_secs(4)
    );
}

/// Анонимный `defaults` сбрасывает настройки: новый бэкенд видит только встроенные значения,
/// а не таймаут из предыдущего `defaults`. Бэкенд, объявленный раньше сброса, видит старый.
#[test]
fn later_anonymous_defaults_resets_earlier_settings_for_later_sections_only() {
    let src = "defaults\n\
               \x20   mode http\n\
               \x20   timeout connect 2s\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   acl a hdr(host) -i a.example.com\n\
               \x20   acl b hdr(host) -i b.example.com\n\
               \x20   use_backend early if a\n\
               \x20   use_backend late if b\n\
               backend early\n\
               \x20   server s1 10.0.0.1:8080\n\
               defaults\n\
               \x20   mode http\n\
               backend late\n\
               \x20   server s2 10.0.0.2:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(
        only_proxy(&cfg, "a.example.com").timeouts.connect,
        Duration::from_secs(2)
    );
    assert_eq!(
        only_proxy(&cfg, "b.example.com").timeouts.connect,
        Duration::from_secs(5)
    );
}

#[test]
fn named_defaults_selected_with_from() {
    let src = "defaults base\n\
               \x20   mode http\n\
               \x20   timeout connect 2s\n\
               defaults other\n\
               \x20   mode http\n\
               \x20   timeout connect 9s\n\
               frontend web from base\n\
               \x20   bind :8080\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app from base\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(
        only_proxy(&cfg, "a.example.com").timeouts.connect,
        Duration::from_secs(2)
    );
}

#[test]
fn backend_without_from_uses_latest_defaults_before_it() {
    let src = "defaults base\n\
               \x20   mode http\n\
               \x20   timeout connect 2s\n\
               defaults other\n\
               \x20   mode http\n\
               \x20   timeout connect 9s\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(
        only_proxy(&cfg, "a.example.com").timeouts.connect,
        Duration::from_secs(9)
    );
}

#[test]
fn defaults_without_from_do_not_inherit_previous_defaults() {
    let src = "defaults base\n\
               \x20   mode http\n\
               \x20   timeout connect 2s\n\
               defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(
        only_proxy(&cfg, "a.example.com").timeouts.connect,
        Duration::from_secs(5)
    );
}

#[test]
fn unknown_defaults_reference_is_error() {
    let src = "defaults base\n\
               \x20   mode http\n\
               frontend web from missing\n\
               \x20   bind :8080\n";
    let d = fail(src);
    assert!(has_error(&d, 3, "missing"), "{d:#?}");
}

#[test]
fn duplicate_defaults_name_is_error() {
    let src = "defaults base\n\
               \x20   mode http\n\
               defaults base\n\
               \x20   mode http\n";
    let d = fail(src);
    assert!(has_error(&d, 3, "base"), "{d:#?}");
}

#[test]
fn mode_from_defaults_applies_when_frontend_omits_it() {
    let src = "defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    // Без `mode` в backend тоже работает: режим наследуется из того же defaults.
    let (cfg, _) = ok(src);
    assert_eq!(hosts(&cfg), ["a.example.com"]);
}

#[test]
fn listen_is_frontend_and_backend_in_one_section() {
    let src = "listen web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   timeout connect 3s\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend web if h\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(
        p.backends[0].addr,
        Address::Ip("10.0.0.1:8080".parse().unwrap())
    );
    assert_eq!(p.timeouts.connect, Duration::from_secs(3));
    assert_eq!(cfg.listen.http, Some(Address::Any { port: 8080 }));
}

#[test]
fn listen_tcp_mode_is_tcp_listener_with_its_own_servers() {
    let src = "listen pg\n\
               \x20   bind :5432\n\
               \x20   mode tcp\n\
               \x20   balance first\n\
               \x20   server d1 10.0.1.1:5432\n";
    let (cfg, _) = ok(src);
    assert_eq!(cfg.tcp.len(), 1);
    assert_eq!(cfg.tcp[0].listen, Address::Any { port: 5432 });
    assert_eq!(
        cfg.tcp[0].pool.backends[0].addr,
        Address::Ip("10.0.1.1:5432".parse().unwrap())
    );
    assert_eq!(cfg.tcp[0].pool.balance, Balance::First);
}

/// `balance` из `defaults` наследуется во фронтенд, где HAProxy его просто игнорирует.
/// Ошибка нужна только тогда, когда директива написана прямо в неподходящей секции.
#[test]
fn inherited_backend_only_directive_is_ignored_in_frontend_without_error() {
    let src = "defaults\n\
               \x20   mode http\n\
               \x20   balance roundrobin\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(hosts(&cfg), ["a.example.com"]);
}

#[test]
fn balance_written_directly_in_frontend_is_still_error() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   balance roundrobin\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 4, "balance"), "{d:#?}");
}

/// `http-request` из `defaults` наследуется во TCP-фронтенд: там это не применимо и молча пропускается.
/// Тот же `http-request`, написанный прямо во фронтенде `mode tcp`, — ошибка.
#[test]
fn inherited_http_request_is_ignored_by_tcp_frontend() {
    let src = "defaults\n\
               \x20   mode http\n\
               \x20   http-request set-header X-A 1\n\
               frontend pg\n\
               \x20   bind :5432\n\
               \x20   mode tcp\n\
               \x20   default_backend db\n\
               backend db\n\
               \x20   mode tcp\n\
               \x20   server d1 10.0.1.1:5432\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(cfg.tcp.len(), 1);
}
