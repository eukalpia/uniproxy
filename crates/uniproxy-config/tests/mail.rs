//! `mailers` and `alerts`: what they take, what they inherit, and what is refused at load time.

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

fn errs(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

const MAILERS: &str = "mailers:\n  ops:\n    servers: [\"10.0.0.5:25\", \"mail.internal:25\"]\n    timeout: 20s\n";

fn route_alerts(c: &Config, site: usize, route: usize) -> Option<EmailAlerts> {
    match &c.sites[site].routes[route].action {
        Action::Proxy(p) => p.alerts.clone(),
        Action::Redirect(_) => None,
    }
}

#[test]
fn a_mailers_section_takes_servers_and_timeout() {
    let c = load(&format!("{MAILERS}sites:\n  a.com:\n    to: a:1\n"));
    let m = &c.mailers[0];
    assert_eq!(m.name, "ops");
    assert_eq!(m.timeout, Duration::from_secs(20));
    assert_eq!(m.servers.len(), 2);
    assert!(matches!(&m.servers[0], Address::Ip(a) if a.port() == 25));
    assert!(matches!(&m.servers[1], Address::Name { host, port: 25 } if host == "mail.internal"));
}

#[test]
fn the_timeout_of_a_mailers_section_is_ten_seconds_by_default() {
    let c = load("mailers:\n  ops: { servers: [\"10.0.0.5:25\"] }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(c.mailers[0].timeout, Duration::from_secs(10));
}

#[test]
fn alerts_of_a_site_with_to_are_its_route_s() {
    let src = format!(
        "{MAILERS}sites:\n  app.example.com:\n    to: [\"a:1\", \"b:1\"]\n    alerts: {{ mailers: ops, from: proxy@example.com, to: [ops@example.com], level: alert, hostname: lb1 }}\n"
    );
    let c = load(&src);
    let a = route_alerts(&c, 0, 0).expect("alerts");
    assert_eq!(a.mailers, "ops");
    assert_eq!(a.from, "proxy@example.com");
    assert_eq!(a.to, vec!["ops@example.com".to_string()]);
    assert_eq!(a.level, SyslogLevel::Alert);
    assert_eq!(a.hostname.as_deref(), Some("lb1"));
}

#[test]
fn alerts_default_to_level_alert_and_the_to_key_takes_one_address() {
    let c = load(&format!("{MAILERS}sites:\n  a.com:\n    to: a:1\n    alerts: {{ mailers: ops, from: p@example.com, to: ops@example.com }}\n"));
    let a = route_alerts(&c, 0, 0).unwrap();
    assert_eq!(a.to, vec!["ops@example.com".to_string()]);
    assert_eq!(a.level, SyslogLevel::Alert);
    assert_eq!(a.hostname, None);
}

#[test]
fn routes_inherit_the_alerts_of_their_site_key_by_key() {
    let src = format!(
        "{MAILERS}sites:\n  a.com:\n    alerts: {{ mailers: ops, from: p@example.com, to: ops@example.com, level: notice }}\n    routes:\n      - path: /api\n        to: a:1\n      - path: /web\n        to: b:1\n        alerts: {{ to: web@example.com, level: err }}\n"
    );
    let c = load(&src);
    let api = route_alerts(&c, 0, 0).expect("api inherits");
    assert_eq!(api.to, vec!["ops@example.com".to_string()]);
    assert_eq!(api.level, SyslogLevel::Notice);
    let web = route_alerts(&c, 0, 1).expect("web overrides");
    assert_eq!(web.to, vec!["web@example.com".to_string()]);
    assert_eq!(web.from, "p@example.com");
    assert_eq!(web.level, SyslogLevel::Err);
}

#[test]
fn a_route_without_alerts_and_a_site_without_them_have_none() {
    let c = load("sites:\n  a.com:\n    routes:\n      - to: a:1\n");
    assert!(route_alerts(&c, 0, 0).is_none());
}

#[test]
fn a_tcp_listener_takes_alerts_of_its_own() {
    let src = format!(
        "{MAILERS}tcp:\n  - listen: \":5432\"\n    to: db:5432\n    alerts: {{ mailers: ops, from: p@example.com, to: [dba@example.com], level: info }}\nsites:\n  a.com:\n    to: a:1\n"
    );
    let c = load(&src);
    let a = c.tcp[0].alerts.as_ref().expect("alerts");
    assert_eq!(a.level, SyslogLevel::Info);
    assert_eq!(a.to, vec!["dba@example.com".to_string()]);
}

#[test]
fn a_mailers_section_without_servers_is_an_error() {
    let e = errs("mailers:\n  ops: { timeout: 5s }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(e.iter().any(|m| m.contains("servers")), "{e:?}");
}

#[test]
fn a_mail_server_must_be_a_host_and_port() {
    for bad in ["\"/run/mail.sock\"", "\"unix:/run/mail.sock\"", "\":25\""] {
        let e = errs(&format!("mailers:\n  ops: {{ servers: [{bad}] }}\nsites:\n  a.com:\n    to: a:1\n"));
        assert!(!e.is_empty(), "{bad} accepted");
    }
}

#[test]
fn a_zero_timeout_is_an_error() {
    let e = errs("mailers:\n  ops: { servers: [\"10.0.0.5:25\"], timeout: 0s }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(e, ["config.yaml:2:45: длительность должна быть больше 0"]);
}

#[test]
fn an_alerts_block_that_names_an_undeclared_mailers_section_is_an_error_at_that_place() {
    let src = "sites:\n  a.com:\n    to: a:1\n    alerts: { mailers: nope, from: p@example.com, to: o@example.com }\n";
    let e = errs(src);
    assert!(e.iter().any(|m| m.contains("nope") && m.contains("4:")), "{e:?}");
}

#[test]
fn alerts_without_to_or_from_are_an_error_that_names_the_missing_keys() {
    let e = errs(&format!("{MAILERS}sites:\n  a.com:\n    to: a:1\n    alerts: {{ mailers: ops, from: p@example.com }}\n"));
    assert!(e.iter().any(|m| m.contains("to")), "{e:?}");
}

#[test]
fn an_address_with_a_line_end_a_space_a_nul_or_brackets_is_refused() {
    for bad in [
        "\"p@example.com\\r\\nBcc: x@example.com\"",
        "\"p@example.com\\n\"",
        "\"p@example.com\\u0000\"",
        "\"p @example.com\"",
        "\"<p@example.com>\"",
        "\"p@example.com>\"",
        "\"nodomain\"",
    ] {
        let src = format!("{MAILERS}sites:\n  a.com:\n    to: a:1\n    alerts: {{ mailers: ops, from: {bad}, to: o@example.com }}\n");
        assert!(!errs(&src).is_empty(), "{bad} accepted");
    }
}

#[test]
fn a_recipient_with_a_line_end_is_refused_too() {
    let src = format!("{MAILERS}sites:\n  a.com:\n    to: a:1\n    alerts: {{ mailers: ops, from: p@example.com, to: [\"o@example.com\\r\\nRCPT TO:<x@y.z>\"] }}\n");
    assert!(!errs(&src).is_empty());
}

#[test]
fn an_unknown_level_and_a_bad_hostname_are_errors() {
    let e = errs(&format!("{MAILERS}sites:\n  a.com:\n    to: a:1\n    alerts: {{ mailers: ops, from: p@example.com, to: o@example.com, level: loud }}\n"));
    assert!(e.iter().any(|m| m.contains("loud")), "{e:?}");
    let e = errs(&format!("{MAILERS}sites:\n  a.com:\n    to: a:1\n    alerts: {{ mailers: ops, from: p@example.com, to: o@example.com, hostname: \"a b\" }}\n"));
    assert!(!e.is_empty());
}

#[test]
fn an_alerts_block_on_a_redirect_route_is_an_error() {
    let e = errs(&format!(
        "{MAILERS}sites:\n  a.com:\n    routes:\n      - redirect: \"https://b.com\"\n        alerts: {{ mailers: ops, from: p@example.com, to: o@example.com }}\n"
    ));
    assert!(!e.is_empty());
}

#[test]
fn a_mailers_section_name_must_be_unique() {
    let e = errs("mailers:\n  ops: { servers: [\"10.0.0.5:25\"] }\n  ops: { servers: [\"10.0.0.6:25\"] }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(!e.is_empty());
}
