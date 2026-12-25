//! `mailers` sections and `email-alert` lines: what carries over to `mailers:` and to the alerts
//! of a route or a TCP listener, and what HAProxy refuses or ignores.

use std::time::Duration;

use crate::common::*;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

const MAILERS: &str = "mailers ops\n    mailer smtp1 10.0.0.5:25\n    mailer smtp2 mail.internal:25\n    timeout mail 20s\n";

const ALERTS: &str = "    email-alert mailers ops\n    email-alert from proxy@example.com\n    email-alert to ops@example.com\n    email-alert myhostname lb1\n";

/// A site whose backend has the given lines, as the backend's own.
fn site_with(backend_lines: &str) -> String {
    format!("{MAILERS}frontend web\n    bind :8080\n    mode http\n    use_backend app if {{ hdr(host) -m dom example.com }}\nbackend app\n    mode http\n{backend_lines}    server s1 10.0.0.1:8080\n")
}

#[test]
fn a_mailers_section_becomes_the_mailers_of_the_output_with_its_timeout() {
    let (cfg, _) = ok(&site_with(ALERTS));
    let m = &cfg.mailers[0];
    assert_eq!(m.name, "ops");
    assert_eq!(m.timeout, Duration::from_secs(20));
    assert_eq!(m.servers.len(), 2);
    assert!(matches!(&m.servers[0], Address::Ip(a) if a.port() == 25));
    assert!(matches!(&m.servers[1], Address::Name { host, port: 25 } if host == "mail.internal"));
}

#[test]
fn the_alerts_of_a_backend_go_to_its_route_with_the_level_alert_by_default() {
    let (cfg, _) = ok(&site_with(ALERTS));
    let route = &site(&cfg, "example.com").routes[0];
    let a = proxy(route).alerts.clone().expect("alerts");
    assert_eq!(a.mailers, "ops");
    assert_eq!(a.from, "proxy@example.com");
    assert_eq!(a.to, vec!["ops@example.com".to_string()]);
    assert_eq!(a.level, SyslogLevel::Alert);
    assert_eq!(a.hostname.as_deref(), Some("lb1"));
}

#[test]
fn level_is_taken_as_written() {
    let (cfg, _) = ok(&site_with(&format!("{ALERTS}    email-alert level notice\n")));
    assert_eq!(proxy(&site(&cfg, "example.com").routes[0]).alerts.as_ref().unwrap().level, SyslogLevel::Notice);
}

#[test]
fn a_backend_without_email_alert_has_none() {
    let (cfg, _) = ok(&site_with(""));
    assert!(proxy(&site(&cfg, "example.com").routes[0]).alerts.is_none());
}

#[test]
fn email_alert_in_defaults_is_inherited_by_the_backends_that_use_them() {
    let src = format!(
        "{MAILERS}defaults\n{ALERTS}frontend web\n    bind :8080\n    mode http\n    use_backend app if {{ hdr(host) -m dom example.com }}\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n"
    );
    let (cfg, _) = ok(&src);
    assert!(proxy(&site(&cfg, "example.com").routes[0]).alerts.is_some());
}

#[test]
fn a_listen_in_tcp_mode_gives_its_listener_the_alerts() {
    let src = format!("{MAILERS}listen db\n    bind :5432\n    mode tcp\n{ALERTS}    server d1 10.0.0.9:5432\n");
    let (cfg, _) = ok(&src);
    let a = cfg.tcp[0].pool.alerts.as_ref().expect("alerts of the listener");
    assert_eq!(a.to, vec!["ops@example.com".to_string()]);
}

#[test]
fn a_set_without_to_is_a_warning_and_no_alerts_as_in_haproxy() {
    let lines = "    email-alert mailers ops\n    email-alert from proxy@example.com\n";
    let c = conv(&site_with(lines));
    assert!(c.yaml.is_some(), "{:#?}", c.diagnostics);
    assert!(c.diagnostics.iter().any(|d| d.severity == Severity::Warning && d.message.contains("email-alert")), "{:#?}", c.diagnostics);
    let (cfg, _) = ok(&site_with(lines));
    assert!(proxy(&site(&cfg, "example.com").routes[0]).alerts.is_none());
}

#[test]
fn an_alert_that_names_no_mailers_section_is_an_error_on_its_line() {
    let src = String::from(
        "frontend web\n    bind :8080\n    mode http\n    use_backend app if { hdr(host) -m dom example.com }\nbackend app\n    mode http\n    email-alert mailers nope\n    email-alert from proxy@example.com\n    email-alert to ops@example.com\n    server s1 10.0.0.1:8080\n"
    );
    let d = fail(&src);
    assert!(has_error(&d, 7, "секция mailers \"nope\" не найдена"), "{d:#?}");
}

#[test]
fn a_mailers_section_without_a_mailer_is_dropped_with_a_warning() {
    let src = format!("mailers empty\n    timeout mail 5s\n{}", site_with(""));
    let c = conv(&src);
    assert!(c.diagnostics.iter().any(|d| d.severity == Severity::Warning && d.message.contains("без mailer")), "{:#?}", c.diagnostics);
    let (cfg, _) = ok(&src);
    assert!(cfg.mailers.iter().all(|m| m.name != "empty"));
}

#[test]
fn an_address_with_a_space_in_it_is_an_error_on_its_line() {
    let src = site_with(&ALERTS.replace("proxy@example.com", "proxy @example.com"));
    let d = fail(&src);
    assert!(has_error(&d, 12, "email-alert"), "{d:#?}");
}

#[test]
fn an_unknown_level_is_an_error() {
    let d = fail(&site_with(&format!("{ALERTS}    email-alert level loud\n")));
    assert!(d.iter().any(|x| x.severity == Severity::Error && x.message.contains("loud")), "{d:#?}");
}

#[test]
fn an_address_of_a_mailer_that_is_not_host_and_port_is_an_error() {
    let src = "mailers ops\n    mailer smtp1 /run/mail.sock\n    timeout mail 5s\nfrontend web\n    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(d.iter().any(|x| x.severity == Severity::Error && x.line == 2), "{d:#?}");
}

#[test]
fn a_zero_mail_timeout_is_an_error() {
    let src = "mailers ops\n    mailer smtp1 10.0.0.5:25\n    timeout mail 0\nfrontend web\n    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(d.iter().any(|x| x.severity == Severity::Error && x.message.contains("timeout mail")), "{d:#?}");
}

#[test]
fn email_alert_in_a_frontend_is_a_warning_because_its_servers_are_the_backends() {
    let src = format!("{MAILERS}frontend web\n{ALERTS}    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n");
    let c = conv(&src);
    assert!(c.diagnostics.iter().any(|d| d.severity == Severity::Warning && d.line == 6), "{:#?}", c.diagnostics);
}

#[test]
fn an_unknown_email_alert_parameter_is_an_error() {
    let d = fail(&site_with("    email-alert cc someone@example.com\n"));
    assert!(d.iter().any(|x| x.severity == Severity::Error && x.message.contains("cc")), "{d:#?}");
}
