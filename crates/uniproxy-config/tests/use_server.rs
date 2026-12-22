//! `use-server` (pin a request to a named backend), `force-persist`, `ignore-persist`, and the
//! backend `name:` they refer to.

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

const TWO: &str = "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        name: s1\n      - addr: 10.0.0.2:8080\n        name: s2\n";

#[test]
fn backend_name_is_read() {
    let c = load(TWO);
    assert_eq!(proxy(&c).backends[0].name.as_deref(), Some("s1"));
    assert_eq!(proxy(&c).backends[1].name.as_deref(), Some("s2"));
}

#[test]
fn use_server_lists_name_and_optional_condition() {
    let c = load(&format!("{TWO}    use_server: [\"s2 if admin\", \"s1 unless internal\", \"s1\"]\n    acls:\n      admin: \"hdr(x-admin) -m found\"\n"));
    let u = &proxy(&c).use_server;
    assert_eq!(u.len(), 3);
    assert_eq!(u[0], UseServer { server: "s2".into(), cond: Some("if admin".into()) });
    assert_eq!(u[1], UseServer { server: "s1".into(), cond: Some("unless internal".into()) });
    assert_eq!(u[2], UseServer { server: "s1".into(), cond: None });
}

#[test]
fn force_and_ignore_persist_take_if_or_unless() {
    let c = load(&format!(
        "{TWO}    cookie: {{ name: SRV }}\n    force_persist: [\"if admin\"]\n    ignore_persist: [\"unless admin\"]\n    acls:\n      admin: \"hdr(x-admin) -m found\"\n"
    ));
    assert_eq!(proxy(&c).force_persist, vec!["if admin".to_string()]);
    assert_eq!(proxy(&c).ignore_persist, vec!["unless admin".to_string()]);
}

#[test]
fn unknown_server_name_and_duplicate_names_are_errors() {
    let e = errors(&format!("{TWO}    use_server: [\"nope\"]\n"));
    assert!(e.iter().any(|m| m.contains("nope")), "{e:?}");
    let d = errors("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        name: x\n      - addr: 10.0.0.2:8080\n        name: x\n");
    assert!(d.iter().any(|m| m.contains("уже")), "{d:?}");
}

#[test]
fn bad_conditions_are_errors() {
    assert!(!errors(&format!("{TWO}    use_server: [\"s1 maybe admin\"]\n")).is_empty());
    assert!(!errors(&format!("{TWO}    force_persist: [\"admin\"]\n")).is_empty(), "a condition needs if or unless");
}
