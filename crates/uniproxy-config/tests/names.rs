//! Numbers and names of proxies (routes and tcp listeners) and of listeners (`bind`): `id`,
//! `name`, `label`, `guid_prefix`, and the `guid` of every object, unique in the whole configuration.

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

fn errors(src: &str) -> String {
    match from_yaml(src, "config.yaml") {
        Ok(_) => panic!("expected errors for:\n{src}"),
        Err(list) => list.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"),
    }
}

fn route_ids(c: &Config) -> Vec<u32> {
    c.sites[0]
        .routes
        .iter()
        .filter_map(|r| match &r.action {
            Action::Proxy(p) => Some(p.ident.id),
            _ => None,
        })
        .collect()
}

const ROUTES: &str = "sites:\n  a.test:\n    routes:\n      - path: /a\n        id: 3\n        to: 10.0.0.1:8080\n      - path: /b\n        to: 10.0.0.2:8080\n      - path: /c\n        to: 10.0.0.3:8080\n";

#[test]
fn automatic_proxy_ids_start_at_2_and_skip_the_written_ones() {
    assert_eq!(route_ids(&load(ROUTES)), vec![3, 2, 4]);
}

#[test]
fn a_proxy_id_written_twice_is_an_error_with_both_places() {
    let text = errors(
        "sites:\n  a.test:\n    routes:\n      - path: /a\n        id: 3\n        to: 10.0.0.1:8080\n      - path: /b\n        id: 3\n        to: 10.0.0.2:8080\n",
    );
    assert!(text.contains("id 3 уже занят"), "{text}");
    assert!(text.contains("строке 5"), "{text}");
}

#[test]
fn a_route_guid_and_a_server_guid_share_one_namespace() {
    let text = errors(
        "sites:\n  a.test:\n    routes:\n      - path: /a\n        guid: same\n        to:\n          - addr: 10.0.0.1:8080\n            guid: other\n      - path: /b\n        to:\n          - addr: 10.0.0.2:8080\n            guid: same\n",
    );
    assert!(text.contains("guid \"same\" уже занят"), "{text}");
}

#[test]
fn a_bad_guid_on_a_route_is_an_error() {
    let text = errors("sites:\n  a.test:\n    routes:\n      - path: /a\n        guid: \"bad name\"\n        to: 10.0.0.1:8080\n");
    assert!(text.contains("недопустимый символ"), "{text}");
}

#[test]
fn tcp_listener_names_and_proxy_id_are_kept() {
    let c = load(
        "tcp:\n  - listen: {address: \":5432\", id: 4, name: db, label: \"Database\", guid_prefix: db-listen}\n    id: 7\n    guid: db-proxy\n    to: db1:5432\n",
    );
    let t = &c.tcp[0];
    assert_eq!(t.ident.id, 7);
    assert_eq!(t.ident.guid.as_ref().map(|g| g.value.as_str()), Some("db-proxy"));
    let n = &t.listen_opts.names;
    assert_eq!(n.id, 4);
    assert_eq!(n.name.as_deref(), Some("db"));
    assert_eq!(n.label.as_deref(), Some("Database"));
    assert_eq!(n.guid.as_ref().map(|g| g.value.as_str()), Some("db-listen-0"));
}

#[test]
fn an_automatic_listener_number_is_1_and_the_https_one_2() {
    let c = load("listen:\n  http: {address: \":8080\"}\n  https: {address: \":8443\"}\nsites:\n  a.test:\n    to: 10.0.0.1:8080\n");
    assert_eq!(c.listen.http_opts.names.id, 1);
    assert_eq!(c.listen.https_opts.names.id, 2);
}

#[test]
fn a_listener_guid_prefix_collides_with_a_server_guid() {
    let text = errors(
        "listen:\n  http: {address: \":8080\", guid_prefix: web}\nsites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        guid: web-0\n",
    );
    assert!(text.contains("guid \"web-0\" уже занят"), "{text}");
}

#[test]
fn a_listener_guid_prefix_must_make_a_valid_guid() {
    let long = "a".repeat(126);
    let text = errors(&format!("listen:\n  http: {{address: \":8080\", guid_prefix: \"{long}\"}}\nsites:\n  a.test:\n    to: 10.0.0.1:8080\n"));
    assert!(text.contains("guid_prefix"), "{text}");
    let text = errors("listen:\n  http: {address: \":8080\", guid_prefix: \"a b\"}\nsites:\n  a.test:\n    to: 10.0.0.1:8080\n");
    assert!(text.contains("недопустимый символ"), "{text}");
}

#[test]
fn a_listener_id_written_twice_in_http_and_https_is_an_error() {
    let text = errors("listen:\n  http: {address: \":8080\", id: 5}\n  https: {address: \":8443\", id: 5}\nsites:\n  a.test:\n    to: 10.0.0.1:8080\n");
    assert!(text.contains("id 5 уже занят"), "{text}");
}

#[test]
fn the_admin_listener_takes_no_names() {
    let text = errors("listen:\n  admin: {address: \"127.0.0.1:9000\", name: x}\nsites:\n  a.test:\n    to: 10.0.0.1:8080\n");
    assert!(!text.is_empty(), "{text}");
}
