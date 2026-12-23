//! `stick:` on a route or a site with `to`: the lines are kept in order, with their place in the file.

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

const TWO: &str = "    to:\n      - addr: 10.0.0.1:8080\n        name: s1\n      - addr: 10.0.0.2:8080\n        name: s2\n";

#[test]
fn stick_lines_of_a_site_keep_their_order_and_place() {
    let src = format!(
        "stick_tables:\n  clients: {{ type: ip, size: 1k, expire: 1m, store: [server_id] }}\nsites:\n  a.test:\n{TWO}    stick:\n      - \"match req.cook(SID) table clients\"\n      - \"on src table clients if {{ path_beg /app }}\"\n"
    );
    let c = load(&src);
    let p = proxy(&c);
    let texts: Vec<&str> = p.stick.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(texts, ["match req.cook(SID) table clients", "on src table clients if { path_beg /app }"]);
    assert_eq!(p.stick[1].line, 12, "the line of the rule in the file");
}

#[test]
fn stick_is_allowed_on_a_route_with_to() {
    let src = "stick_tables:\n  t: { type: ip, size: 1k, expire: 1m, store: [server_id] }\nsites:\n  a.test:\n    routes:\n      - path: /api\n        to:\n          - addr: 10.0.0.1:8080\n            name: s1\n        stick: [\"on src table t\"]\n";
    let c = load(src);
    assert_eq!(proxy(&c).stick.len(), 1);
}

#[test]
fn stick_with_redirect_is_an_error() {
    let src = "sites:\n  a.test:\n    routes:\n      - path: /old\n        redirect: https://b.test/\n        stick: [\"on src\"]\n";
    let e = errors(src);
    assert!(e.iter().any(|m| m.contains("stick") && m.contains("redirect")), "{e:?}");
}

#[test]
fn stick_must_be_a_list_of_strings() {
    let src = format!("sites:\n  a.test:\n{TWO}    stick: \"on src table t\"\n");
    let e = errors(&src);
    assert!(!e.is_empty());
}
