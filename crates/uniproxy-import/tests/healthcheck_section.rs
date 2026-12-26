//! `healthcheck NAME` sections (HAProxy 12.9) and `healthcheck NAME` at a server: the section is
//! the check of that server, with the server's own intervals over it.

use crate::common::*;
use std::time::Duration;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

/// A configuration with the given top-level sections and backend lines.
fn conf(top: &str, backend: &str) -> String {
    format!(
        "{top}frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend}"
    )
}

fn line_of(src: &str, start: &str) -> usize {
    src.lines().position(|l| l.starts_with(start)).unwrap() + 1
}

#[test]
fn a_server_takes_the_section_as_its_check() {
    let top = "healthcheck hc1\n    type httpchk GET /health\n    http-check expect status 200\n";
    let src = conf(top, "    server s1 10.0.0.1:8080 check healthcheck hc1\n    server s2 10.0.0.2:8080 check\n");
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    let own = p.backends[0].check.as_ref().expect("the server has its check");
    assert_eq!(own.base_name.as_deref(), Some("hc1"));
    let base = own.base.as_deref().expect("the section is the base");
    assert_eq!(base.kind, CheckKind::Http);
    assert_eq!(base.path.as_deref(), Some("/health"));
    assert_eq!(base.method, "GET");
    assert_eq!(base.expect.len(), 1);
    assert!(p.backends[1].check.is_none(), "the other server keeps the route's check");
}

#[test]
fn the_server_keeps_its_own_intervals_over_the_section() {
    let top = "healthcheck hc1\n    type httpchk GET /health\n";
    let src = conf(top, "    server s1 10.0.0.1:8080 check healthcheck hc1 inter 1s rise 4\n");
    let (cfg, _) = ok(&src);
    let c = only_proxy(&cfg, "a.example.com").backends[0].check.clone().unwrap();
    assert_eq!(c.every, Some(Duration::from_secs(1)));
    assert_eq!(c.rise, Some(4));
    assert_eq!(c.base.unwrap().path.as_deref(), Some("/health"));
}

#[test]
fn tcp_check_rules_of_a_section_are_steps_of_a_connection_check() {
    let top = "healthcheck tc\n    type tcp-check\n    tcp-check send PING\\r\\n\n    tcp-check expect string +PONG\n";
    let src = conf(top, "    server s1 10.0.0.1:8080 check healthcheck tc\n");
    let (cfg, _) = ok(&src);
    let base = only_proxy(&cfg, "a.example.com").backends[0].check.clone().unwrap().base.unwrap();
    assert_eq!(base.kind, CheckKind::Tcp);
    assert_eq!(base.tcp_steps.len(), 2);
}

#[test]
fn a_redis_section_is_a_redis_check() {
    let top = "healthcheck rd\n    type redis-check\n";
    let src = conf(top, "    server s1 10.0.0.1:8080 check healthcheck rd\n");
    let (cfg, _) = ok(&src);
    let base = only_proxy(&cfg, "a.example.com").backends[0].check.clone().unwrap().base.unwrap();
    assert_eq!(base.kind, CheckKind::Redis);
}

#[test]
fn a_section_nobody_uses_still_converts() {
    let top = "healthcheck unused\n    type tcp-check\n";
    let (cfg, d) = ok(&conf(top, "    server s1 10.0.0.1:8080 check\n"));
    assert!(d.iter().all(|x| x.severity != Severity::Error), "{d:#?}");
    assert!(only_proxy(&cfg, "a.example.com").backends[0].check.is_none());
}

#[test]
fn a_section_without_type_is_an_error_at_its_line() {
    let top = "healthcheck hc1\n    http-check expect status 200\n";
    let src = conf(top, "    server s1 10.0.0.1:8080 check healthcheck hc1\n");
    let d = fail(&src);
    assert!(has_error(&d, line_of(&src, "healthcheck hc1"), "нет директивы type"), "{d:#?}");
}

#[test]
fn a_rule_of_another_kind_than_the_type_is_an_error() {
    let top = "healthcheck hc1\n    type httpchk GET /\n    tcp-check send PING\n";
    let src = conf(top, "    server s1 10.0.0.1:8080 check healthcheck hc1\n");
    let d = fail(&src);
    assert!(has_error(&d, line_of(&src, "    tcp-check send PING"), "не подходит к виду проверки"), "{d:#?}");
}

#[test]
fn a_directive_that_a_section_does_not_have_is_an_error() {
    let top = "healthcheck hc1\n    type tcp-check\n    timeout check 1s\n";
    let src = conf(top, "    server s1 10.0.0.1:8080 check healthcheck hc1\n");
    let d = fail(&src);
    assert!(has_error(&d, line_of(&src, "    timeout check"), "не допускается в секции healthcheck"), "{d:#?}");
}

#[test]
fn a_server_that_names_no_section_is_an_error_at_its_line() {
    let src = conf("", "    server s1 10.0.0.1:8080 check healthcheck nope\n");
    let d = fail(&src);
    assert!(has_error(&d, line_of(&src, "    server s1"), "\"nope\" не описан"), "{d:#?}");
}

#[test]
fn two_sections_with_one_name_is_an_error() {
    let top = "healthcheck hc1\n    type tcp-check\nhealthcheck hc1\n    type tcp-check\n";
    let src = conf(top, "    server s1 10.0.0.1:8080 check healthcheck hc1\n");
    let d = fail(&src);
    let second = src.lines().enumerate().filter(|(_, l)| l.starts_with("healthcheck hc1")).nth(1).unwrap().0 + 1;
    assert!(has_error(&d, second, "уже описан"), "{d:#?}");
}

#[test]
fn a_name_the_configuration_does_not_take_is_renamed_with_a_warning() {
    let top = "healthcheck \"a:b\"\n    type tcp-check\n";
    let src = conf(top, "    server s1 10.0.0.1:8080 check healthcheck a:b\n");
    let (cfg, d) = ok(&src);
    assert!(has_warning(&d, line_of(&src, "healthcheck \"a:b\""), "\"a_b\""), "{d:#?}");
    let c = only_proxy(&cfg, "a.example.com").backends[0].check.clone().unwrap();
    assert_eq!(c.base_name.as_deref(), Some("a_b"));
}

#[test]
fn healthcheck_at_a_server_without_check_is_a_warning_and_no_check() {
    let top = "healthcheck hc1\n    type tcp-check\n";
    let src = conf(top, "    server s1 10.0.0.1:8080 healthcheck hc1\n");
    let (cfg, d) = ok(&src);
    assert!(has_warning(&d, line_of(&src, "    server s1"), "healthcheck"), "{d:#?}");
    assert!(only_proxy(&cfg, "a.example.com").backends[0].check.is_none());
}

/// The fourth word of `type httpchk` is a log format, as that of `option httpchk`.
#[test]
fn a_format_for_the_host_goes_with_the_section() {
    let src = "frontend web\n    bind :8080\n    mode http\n    default_backend app\nhealthcheck h\n    type httpchk GET /up HTTP/1.1 %[srv_name]\nbackend app\n    mode http\n    server s1 10.0.0.1:80 check healthcheck h\n";
    let (cfg, _) = ok(src);
    let base = only_proxy(&cfg, "*").backends[0].check.as_ref().unwrap().base.clone().unwrap();
    assert_eq!((base.path.as_deref(), base.host.as_deref()), (Some("/up"), Some("%[srv_name]")));
}
