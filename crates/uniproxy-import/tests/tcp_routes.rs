//! `use_backend X if ...` in `mode tcp` becomes a route of the listener with the pool of X.

use crate::common;
use common::*;
use uniproxy_config::model::{Address, Balance};

fn ip(s: &str) -> Address {
    Address::Ip(s.parse().unwrap())
}

const SNI: &str = "frontend fe\n\
    \x20   bind :443\n\
    \x20   mode tcp\n\
    \x20   tcp-request inspect-delay 5s\n\
    \x20   tcp-request content accept if { req.ssl_hello_type 1 }\n\
    \x20   use_backend mail if { req.ssl_sni -i mail.example.com }\n\
    \x20   default_backend web\n\
    backend mail\n\
    \x20   mode tcp\n\
    \x20   balance leastconn\n\
    \x20   server m1 10.0.0.1:443\n\
    backend web\n\
    \x20   mode tcp\n\
    \x20   server w1 10.0.0.9:443\n";

#[test]
fn a_conditional_use_backend_is_a_route_with_its_pool() {
    let (cfg, _) = ok(SNI);
    let l = &cfg.tcp[0];
    assert_eq!(l.pool.backends.len(), 1, "the default pool is web");
    assert_eq!(l.pool.backends[0].addr, ip("10.0.0.9:443"));
    assert_eq!(l.routes.len(), 1);
    let r = &l.routes[0];
    assert_eq!(r.name.as_deref(), Some("mail"));
    assert_eq!(r.cond.as_ref().map(|c| c.text.as_str()), Some("if { req.ssl_sni -i mail.example.com }"));
    assert_eq!(r.pool.balance, Balance::LeastConn);
    assert_eq!(r.pool.backends[0].addr, ip("10.0.0.1:443"));
}

#[test]
fn routes_without_default_backend_leave_the_listener_without_servers() {
    let src = SNI.replace("    default_backend web\n", "");
    let src = src.replace("backend web\n    mode tcp\n    server w1 10.0.0.9:443\n", "");
    let (cfg, _) = ok(&src);
    let l = &cfg.tcp[0];
    assert!(l.pool.backends.is_empty());
    assert_eq!(l.routes.len(), 1);
}

#[test]
fn a_backend_used_twice_is_one_route_and_a_use_route() {
    let src = SNI.replace("    default_backend web\n", "    use_backend mail if { req.ssl_sni -i other.example.com }\n    default_backend web\n");
    let (cfg, _) = ok(&src);
    let routes = &cfg.tcp[0].routes;
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].name.as_deref(), Some("mail"));
    assert!(routes[0].use_route.is_none(), "the first rule gives the pool");
    assert_eq!(routes[1].use_route.as_ref().map(|u| u.text.as_str()), Some("mail"), "the second rule names that route");
    assert!(routes[1].pool.backends.is_empty(), "and has no pool of its own");
    assert_eq!(cfg.tcp[0].pool.backends.len(), 1, "the default pool is web");
}

/// The condition of a route is the line as it stands: quotes and backslashes stay.
#[test]
fn a_route_condition_keeps_its_quotes_and_backslashes() {
    let src = SNI.replace(
        "use_backend mail if { req.ssl_sni -i mail.example.com }",
        "use_backend mail if { req.ssl_sni -m reg \"^a b$\" } || { req.ssl_sni -m reg '^x\\.y' }",
    );
    let (cfg, _) = ok(&src);
    assert_eq!(
        cfg.tcp[0].routes[0].cond.as_ref().map(|c| c.text.as_str()),
        Some("if { req.ssl_sni -m reg \"^a b$\" } || { req.ssl_sni -m reg '^x\\.y' }")
    );
}

/// `use_backend X unless COND` in TCP is carried over as a route with `unless`.
#[test]
fn an_unless_use_backend_is_a_route_with_unless_in_tcp() {
    let src = SNI.replace("use_backend mail if { req.ssl_sni -i mail.example.com }", "use_backend mail unless { src 10.0.0.0/8 }");
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tcp[0].routes[0].cond.as_ref().map(|c| c.text.as_str()), Some("unless { src 10.0.0.0/8 }"));
}

const TWO_FRONTENDS: &str = "frontend fe1\n\
    \x20   bind :443\n\
    \x20   mode tcp\n\
    \x20   use_backend mail if { req.ssl_sni -i mail.example.com }\n\
    \x20   default_backend web\n\
    frontend fe2\n\
    \x20   bind :444\n\
    \x20   mode tcp\n\
    \x20   use_backend mail if { req.ssl_sni -i mail.example.org }\n\
    \x20   default_backend web\n\
    backend mail\n\
    \x20   mode tcp\n\
    \x20   id 7\n\
    \x20   guid mailguid\n\
    \x20   server m1 10.0.0.1:443\n\
    backend web\n\
    \x20   mode tcp\n\
    \x20   server w1 10.0.0.9:443\n";

/// The route of a backend gets its `id` and `guid`; a second frontend that uses the backend gets
/// automatic ones, and the importer says so.
#[test]
fn a_route_gets_the_id_and_guid_of_its_backend_only_in_the_first_frontend() {
    let (cfg, diags) = ok(TWO_FRONTENDS);
    let first = &cfg.tcp[0].routes[0];
    assert_eq!(first.ident.id, 7);
    assert_eq!(first.ident.guid.as_ref().map(|g| g.value.as_str()), Some("mailguid"));
    let second = &cfg.tcp[1].routes[0];
    assert_ne!(second.ident.id, 7, "the id is unique: the second route has its own");
    assert!(second.ident.guid.is_none());
    assert!(diags.iter().any(|d| d.message.contains("id и guid бэкенда получил только первый фронтенд")), "{diags:#?}");
}

#[test]
fn a_condition_may_have_tabs_for_spaces() {
    let (cfg, _) = ok(&SNI.replace("mail if { req.ssl_sni -i mail.example.com }", "mail\tif\t{\treq.ssl_sni\t-i\tmail.example.com }"));
    assert!(cfg.tcp[0].routes[0].cond.as_ref().is_some_and(|c| c.text.starts_with("if ") && c.text.contains("mail.example.com")));
}
