//! `server_state` of a route and of a TCP pool: `global` (the default), `off`, or a file.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Action, PoolState};

fn route_state(key: &str) -> PoolState {
    let src = format!("sites:\n  a.com:\n    routes:\n      - name: app\n        to: [\"a:1\"]\n        {key}\n");
    let c = from_yaml(&src, "t.yaml").unwrap();
    match &c.sites[0].routes[0].action {
        Action::Proxy(p) => p.server_state.clone(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_route_takes_global_off_or_a_file() {
    assert_eq!(route_state(""), PoolState::Global);
    assert_eq!(route_state("server_state: global"), PoolState::Global);
    assert_eq!(route_state("server_state: off"), PoolState::Off);
    assert_eq!(route_state("server_state: /var/state/app"), PoolState::File("/var/state/app".into()));
}

#[test]
fn an_empty_file_name_is_an_error() {
    let src = "sites:\n  a.com:\n    routes:\n      - name: app\n        to: [\"a:1\"]\n        server_state: \"\"\n";
    assert!(from_yaml(src, "t.yaml").is_err());
}

#[test]
fn a_tcp_pool_takes_its_own_state_and_a_route_of_it_inherits_the_listener_s() {
    let src = "tcp:\n  - listen: \":5432\"\n    server_state: /var/state/db\n    to: [\"a:5432\"]\n    routes:\n      - name: r\n        if: \"{ req.ssl_sni -i db.example.com }\"\n        to: [\"b:5432\"]\n";
    let c = from_yaml(src, "t.yaml").unwrap();
    assert_eq!(c.tcp[0].pool.server_state, PoolState::File("/var/state/db".into()));
    assert_eq!(c.tcp[0].routes[0].pool.server_state, PoolState::File("/var/state/db".into()));
}
