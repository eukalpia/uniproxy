//! TCP backends: `balance hash`, `balance rdp-cookie`, `persist rdp-cookie`, `allbackups`,
//! `fullconn` and `hash-type` become the TCP listener's own settings.

use crate::common;
use common::*;
use uniproxy_config::model::Balance;

const PG: &str = "frontend pg\n\
    \x20   bind :5432\n\
    \x20   mode tcp\n\
    \x20   default_backend db\n\
    backend db\n\
    \x20   mode tcp\n\
    \x20   balance first\n\
    \x20   server d1 10.0.1.1:5432 check\n\
    \x20   server d2 10.0.1.2:5432 check\n";

fn with_balance(line: &str) -> String {
    PG.replace("    balance first\n", &format!("    balance {line}\n"))
}

#[test]
fn balance_hash_of_a_tcp_sample_is_kept() {
    let (cfg, _) = ok(&with_balance("hash src"));
    assert_eq!(cfg.tcp[0].pool.balance, Balance::Hash("src".into()));
}

#[test]
fn balance_hash_of_an_http_sample_is_an_error_at_its_line() {
    let src = with_balance("hash req.hdr(host)");
    let line = src.lines().position(|l| l.contains("balance hash")).unwrap() + 1;
    let d = fail(&src);
    assert!(has_error(&d, line, "HTTP"), "{d:?}");
}

#[test]
fn balance_rdp_cookie_and_static_rr_are_kept() {
    assert_eq!(ok(&with_balance("rdp-cookie")).0.tcp[0].pool.balance, Balance::RdpCookie("mstshash".into()));
    assert_eq!(ok(&with_balance("static-rr")).0.tcp[0].pool.balance, Balance::StaticRr);
}

#[test]
fn persist_rdp_cookie_becomes_the_listeners_persistence() {
    let src = PG.replace("    server d1", "    persist rdp-cookie\n    server d1");
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tcp[0].pool.persist_rdp_cookie.as_deref(), Some("msts"));
    let src = PG.replace("    server d1", "    persist rdp-cookie(mstshash)\n    server d1");
    assert_eq!(ok(&src).0.tcp[0].pool.persist_rdp_cookie.as_deref(), Some("mstshash"));
}

#[test]
fn persist_rdp_cookie_in_an_http_backend_is_an_error() {
    let src = "frontend a\n    bind :8080\n    mode http\n    default_backend b\nbackend b\n    mode http\n    persist rdp-cookie\n    server s1 10.0.0.1:80\n";
    let d = fail(src);
    assert!(d.iter().any(|x| x.message.contains("rdp-cookie")), "{d:?}");
}

#[test]
fn allbackups_and_fullconn_are_the_listeners() {
    let src = PG.replace("    server d1", "    option allbackups\n    fullconn 40\n    server d1");
    let (cfg, _) = ok(&src);
    assert!(cfg.tcp[0].pool.allbackups);
    assert_eq!(cfg.tcp[0].pool.fullconn, Some(40));
}

#[test]
fn max_session_srv_conns_is_said_to_do_nothing_in_tcp() {
    let src = PG.replace("    server d1", "    max-session-srv-conns 3\n    server d1");
    let line = src.lines().position(|l| l.contains("max-session-srv-conns")).unwrap() + 1;
    let (_, d) = ok(&src);
    assert!(has_warning(&d, line, "max-session-srv-conns"), "{d:?}");
}
