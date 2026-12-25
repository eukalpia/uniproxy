//! `option mysql-check`, `pgsql-check`, `ldap-check`, `ssl-hello-chk` become the health kind of
//! the backend; their arguments are checked as tcpcheck.c reads them.

use crate::common;
use common::*;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

fn tcp_backend(option: &str) -> String {
    format!(
        "frontend db\n\
        \x20   bind :5432\n\
        \x20   mode tcp\n\
        \x20   default_backend pool\n\
        backend pool\n\
        \x20   mode tcp\n\
        \x20   {option}\n\
        \x20   server d1 10.0.1.1:5432 check inter 3s fall 2 rise 1\n"
    )
}

fn listener_kind(option: &str) -> CheckKind {
    let (cfg, _) = ok(&tcp_backend(option));
    cfg.tcp[0].pool.health.kind.clone()
}

#[test]
fn mysql_check_with_user_and_mode_becomes_the_listener_health() {
    let want = |mode| CheckKind::Mysql { user: Some("haproxy".into()), mode };
    assert_eq!(listener_kind("option mysql-check user haproxy"), want(MysqlMode::Post41));
    assert_eq!(listener_kind("option mysql-check user haproxy post-41"), want(MysqlMode::Post41));
    assert_eq!(listener_kind("option mysql-check user haproxy pre-41"), want(MysqlMode::Pre41));
    assert_eq!(listener_kind("option mysql-check"), CheckKind::Mysql { user: None, mode: MysqlMode::Post41 });
}

#[test]
fn pgsql_ldap_and_ssl_hello_checks_import() {
    assert_eq!(listener_kind("option pgsql-check user haproxy"), CheckKind::Pgsql { user: "haproxy".into() });
    assert_eq!(listener_kind("option ldap-check"), CheckKind::Ldap);
    assert_eq!(listener_kind("option ssl-hello-chk"), CheckKind::SslHello);
}

#[test]
fn wire_check_on_an_http_backend_keeps_the_route_path() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   default_backend app\n\
        backend app\n\
        \x20   mode http\n\
        \x20   option pgsql-check user haproxy\n\
        \x20   server a1 10.0.0.1:8080 check\n";
    let (cfg, _) = ok(src);
    let route = &cfg.sites[0].routes[0];
    let Action::Proxy(p) = &route.action else { panic!("not a proxy") };
    assert_eq!(p.health.kind, CheckKind::Pgsql { user: "haproxy".into() });
    assert!(p.health.enabled);
}

#[test]
fn wire_checks_with_bad_arguments_are_errors_with_their_option_name() {
    let cases = [
        ("option pgsql-check", "option pgsql-check"),
        ("option pgsql-check user", "option pgsql-check"),
        ("option mysql-check user", "option mysql-check"),
        ("option mysql-check user haproxy post-80", "post-80"),
        ("option mysql-check user haproxy sha2", "option mysql-check"),
        ("option mysql-check pre-41", "option mysql-check"),
        ("option ldap-check extra", "option ldap-check"),
        ("option ssl-hello-chk user haproxy", "option ssl-hello-chk"),
    ];
    for (option, want) in cases {
        let diags = fail(&tcp_backend(option));
        assert!(
            diags.iter().any(|d| d.severity == Severity::Error && d.message.contains(want)),
            "{option}: {diags:#?}"
        );
    }
}
