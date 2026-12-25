//! Server `id` (a number in its route) and `guid` (a name in the whole configuration): the
//! automatic numbers, the checks of a written one, and the errors at load.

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

fn servers(c: &Config, site: usize) -> &[Backend] {
    match &c.sites[site].routes[0].action {
        Action::Proxy(p) => &p.backends,
        other => panic!("expected proxy, got {other:?}"),
    }
}

#[test]
fn automatic_numbers_go_in_order_and_skip_the_written_ones() {
    let c = load(
        "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n      - addr: 10.0.0.2:8080\n        id: 2\n      - addr: 10.0.0.3:8080\n      - addr: 10.0.0.4:8080\n        id: 4\n      - addr: 10.0.0.5:8080\n",
    );
    let ids: Vec<u32> = servers(&c, 0).iter().map(|b| b.id).collect();
    assert_eq!(ids, vec![1, 2, 3, 4, 5]);
    assert_eq!(servers(&c, 0)[1].id_at, Some((6, 13)));
    assert_eq!(servers(&c, 0)[0].id_at, None);
}

#[test]
fn a_configuration_without_ids_and_guids_gives_numbers_only() {
    let c = load("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        name: s1\n      - 10.0.0.2:8080\n");
    let s = servers(&c, 0);
    assert_eq!(s.iter().map(|b| b.id).collect::<Vec<_>>(), vec![1, 2]);
    assert!(s.iter().all(|b| b.guid.is_none() && b.id_at.is_none()));
}

#[test]
fn the_same_id_in_one_route_is_an_error_with_both_places() {
    let errs = errors(
        "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        id: 7\n      - addr: 10.0.0.2:8080\n        id: 7\n",
    );
    let text = errs.join("\n");
    assert!(text.contains("id 7 уже занят"), "{text}");
    assert!(text.contains("строка 5"), "the earlier place is named: {text}");
    assert!(text.contains(":7:"), "the later place is the error's: {text}");
}

#[test]
fn the_same_id_in_two_routes_is_fine() {
    let c = load(
        "sites:\n  a.test:\n    routes:\n      - path: /a\n        to:\n          - addr: 10.0.0.1:8080\n            id: 7\n      - path: /b\n        to:\n          - addr: 10.0.0.2:8080\n            id: 7\n",
    );
    assert_eq!(servers(&c, 0).len(), 1);
}

#[test]
fn id_must_be_from_1_to_the_u32_maximum() {
    for bad in ["0", "4294967296", "-1", "x"] {
        let errs = errors(&format!("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        id: {bad}\n"));
        assert!(errs.join("\n").contains("id: ожидалось число от 1 до 4294967295"), "{bad}: {errs:?}");
    }
    let c = load("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        id: 4294967295\n");
    assert_eq!(servers(&c, 0)[0].id, 4_294_967_295);
}

#[test]
fn guid_is_kept_as_written() {
    let c = load("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        guid: srv-A.1:x_y\n");
    let g = servers(&c, 0)[0].guid.clone().expect("guid");
    assert_eq!(g.value, "srv-A.1:x_y");
    assert_eq!((g.line, g.col), (5, 15));
}

#[test]
fn guid_syntax_follows_haproxy() {
    let long = "a".repeat(128);
    for bad in ["bad/name", "sp ace", "ключ"] {
        let errs = errors(&format!("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        guid: \"{bad}\"\n"));
        assert!(errs.join("\n").contains("недопустимый символ"), "{bad}: {errs:?}");
    }
    let errs = errors(&format!("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        guid: \"{long}\"\n"));
    assert!(errs.join("\n").contains("длина от 1 до 127"), "{errs:?}");
    let errs = errors("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        guid: \"\"\n");
    assert!(errs.join("\n").contains("длина от 1 до 127"), "{errs:?}");
    let ok = "a".repeat(127);
    load(&format!("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        guid: \"{ok}\"\n"));
}

#[test]
fn guid_is_unique_in_the_whole_configuration() {
    let errs = errors(
        "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        guid: same\n  b.test:\n    to:\n      - addr: 10.0.0.2:8080\n        guid: same\n",
    );
    let text = errs.join("\n");
    assert!(text.contains("guid \"same\" уже занят"), "{text}");
    assert!(text.contains("строка 5"), "{text}");
}

#[test]
fn guid_of_a_tcp_server_is_checked_against_the_routes() {
    let errs = errors(
        "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        guid: shared\ntcp:\n  - listen: \":5432\"\n    to:\n      - addr: db1:5432\n        guid: shared\n",
    );
    assert!(errs.join("\n").contains("guid \"shared\" уже занят"), "{errs:?}");
}

#[test]
fn id_and_guid_do_not_go_with_replicas() {
    let errs = errors("sites:\n  a.test:\n    to:\n      - addr: app.test:8080\n        replicas: 3\n        id: 1\n");
    assert!(errs.join("\n").contains("id называет один сервер"), "{errs:?}");
    let errs = errors("sites:\n  a.test:\n    to:\n      - addr: app.test:8080\n        replicas: 3\n        guid: g\n");
    assert!(errs.join("\n").contains("guid называет один сервер"), "{errs:?}");
}
