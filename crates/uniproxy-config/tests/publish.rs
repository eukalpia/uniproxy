//! `be_unpublished` and `force_be_switch` of a route: read as written, and refused where a route
//! has no servers to publish.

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

const TWO: &str = "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        name: s1\n";

#[test]
fn a_route_is_published_unless_it_says_otherwise() {
    let c = load(TWO);
    assert!(!proxy(&c).be_unpublished);
    assert!(proxy(&c).force_be_switch.is_empty());
}

#[test]
fn be_unpublished_and_force_be_switch_are_read() {
    let c = load(&format!(
        "{TWO}    be_unpublished: true\n    force_be_switch: [\"if admin\", \"unless internal\"]\n    acls:\n      admin: \"hdr(x-admin) -m found\"\n      internal: \"src 10.0.0.0/8\"\n"
    ));
    assert!(proxy(&c).be_unpublished);
    assert_eq!(proxy(&c).force_be_switch, vec!["if admin".to_string(), "unless internal".to_string()]);
}

#[test]
fn force_be_switch_needs_if_or_unless() {
    let e = errors(&format!("{TWO}    force_be_switch: [\"admin\"]\n"));
    assert!(e.iter().any(|m| m.contains("if или unless")), "{e:?}");
}

#[test]
fn a_route_of_files_alone_cannot_be_unpublished() {
    let e = errors("sites:\n  a.test:\n    files: { root: /srv }\n    be_unpublished: true\n");
    assert!(e.iter().any(|m| m.contains("be_unpublished")), "{e:?}");
}
