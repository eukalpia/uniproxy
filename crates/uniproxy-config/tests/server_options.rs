//! Options of one server of a route: `send_proxy`.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn proxy_of(src: &str) -> Proxy {
    let c = match from_yaml(src, "config.yaml") {
        Ok(c) => c,
        Err(list) => panic!("expected Ok, got errors: {list:?}"),
    };
    match &c.sites[0].routes[0].action {
        Action::Proxy(p) => p.clone(),
        other => panic!("expected proxy, got {other:?}"),
    }
}

fn errors(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => panic!("expected errors for:\n{src}"),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

#[test]
fn send_proxy_is_per_server_and_off_by_default() {
    let p = proxy_of(
        "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        send_proxy: v2\n      - 10.0.0.2:8080\n",
    );
    assert_eq!(p.backends[0].send_proxy, ProxyProtocol::V2);
    assert_eq!(p.backends[1].send_proxy, ProxyProtocol::Off);
}

#[test]
fn send_proxy_v1_and_v2_only() {
    let p = proxy_of("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        send_proxy: v1\n");
    assert_eq!(p.backends[0].send_proxy, ProxyProtocol::V1);
    let e = errors("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        send_proxy: v3\n");
    assert!(e.iter().any(|m| m.contains("\"v3\"") && m.contains("off, v1, v2")), "{e:?}");
}

#[test]
fn disabled_is_a_backend_option_off_by_default() {
    let p = proxy_of("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        disabled: true\n      - 10.0.0.2:8080\n");
    assert!(p.backends[0].disabled);
    assert!(!p.backends[1].disabled);
}

#[test]
fn a_tcp_server_may_be_disabled_but_has_no_queue_of_its_own() {
    let tcp = |option: &str| format!("tcp:\n  - listen: \":5432\"\n    to:\n      - addr: 10.0.0.1:5432\n        {option}\n");
    assert!(from_yaml(&tcp("disabled: true"), "config.yaml").unwrap().tcp[0].backends[0].disabled);
    let e = errors(&tcp("maxqueue: 5"));
    assert!(e.iter().any(|m| m.contains("maxqueue") && m.contains("tcp")), "{e:?}");
}

/// Two routes: `ra` tracks `rb`, whose server `s2` has health checks (`health: {path: /up}`) or not.
fn two_routes(health_b: &str, track_a: &str) -> String {
    let health = if health_b.is_empty() { String::new() } else { format!("        health: {health_b}\n") };
    format!(
        "sites:\n  a.test:\n    routes:\n      - name: ra\n        to:\n          - addr: 10.0.0.1:8080\n            name: s1\n            track: \"{track_a}\"\n  b.test:\n    routes:\n      - name: rb\n        to:\n          - addr: 10.0.0.2:8080\n            name: s2\n{health}"
    )
}

#[test]
fn track_names_a_server_of_another_route_that_has_a_check() {
    let c = from_yaml(&two_routes("{path: /up}", "rb/s2"), "config.yaml").unwrap();
    let Action::Proxy(a) = &c.sites[0].routes[0].action else { panic!() };
    let t = a.backends[0].track.clone().expect("track");
    assert_eq!((t.route.as_deref(), t.server.as_str()), (Some("rb"), "s2"));
}

#[test]
fn track_errors_name_the_problem() {
    let e = errors(&two_routes("{path: /up}", "nope/s2"));
    assert!(e.iter().any(|m| m.contains("маршрута \"nope\" нет")), "{e:?}");
    let e = errors(&two_routes("{path: /up}", "rb/zz"));
    assert!(e.iter().any(|m| m.contains("нет сервера с name \"zz\"")), "{e:?}");
    let e = errors(&two_routes("{path: /up}", "ra/s1"));
    assert!(e.iter().any(|m| m.contains("самим собой")), "{e:?}");
}

#[test]
fn track_target_without_a_check_is_an_error() {
    // Routes check by default; `health: false` turns the check off.
    let e = errors(&two_routes("off", "rb/s2"));
    assert!(e.iter().any(|m| m.contains("нет проверки здоровья")), "{e:?}");
}

#[test]
fn track_chain_ends_at_a_check_and_loops_are_errors() {
    // ra -> rb (no check of its own, tracks rc), rc has the check: a chain, allowed.
    let chain = "sites:\n  a.test:\n    routes:\n      - name: ra\n        to:\n          - addr: 10.0.0.1:8080\n            name: s1\n            track: rb/s2\n  b.test:\n    routes:\n      - name: rb\n        to:\n          - addr: 10.0.0.2:8080\n            name: s2\n            track: rc/s3\n  c.test:\n    routes:\n      - name: rc\n        health: {path: /up}\n        to:\n          - addr: 10.0.0.3:8080\n            name: s3\n";
    assert!(from_yaml(chain, "config.yaml").is_ok());
    // Loop: ra/s1 tracks rb/s2, which tracks ra/s1.
    let loop_src = "sites:\n  a.test:\n    routes:\n      - name: ra\n        health: {path: /up}\n        to:\n          - addr: 10.0.0.1:8080\n            name: s1\n            track: rb/s2\n  b.test:\n    routes:\n      - name: rb\n        to:\n          - addr: 10.0.0.2:8080\n            name: s2\n            track: ra/s1\n";
    let e = errors(loop_src);
    assert!(e.iter().any(|m| m.contains("замыкается")), "{e:?}");
}

#[test]
fn route_names_are_unique_and_track_is_http_only() {
    let dup = "sites:\n  a.test:\n    routes:\n      - name: r\n        to: 10.0.0.1:80\n  b.test:\n    routes:\n      - name: r\n        to: 10.0.0.2:80\n";
    assert!(errors(dup).iter().any(|m| m.contains("уже занято")));
    let tcp = "tcp:\n  - listen: \":5432\"\n    to:\n      - addr: 10.0.0.1:5432\n        track: rb/s2\n";
    assert!(errors(tcp).iter().any(|m| m.contains("track")));
}

#[test]
fn maxqueue_is_a_backend_number_zero_by_default() {
    let p = proxy_of("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        maxqueue: 5\n      - 10.0.0.2:8080\n");
    assert_eq!((p.backends[0].maxqueue, p.backends[1].maxqueue), (5, 0));
}

#[test]
fn what_happens_to_the_sessions_when_a_server_goes_or_comes() {
    let of = |option: &str| format!("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        {option}\n");
    let b = &proxy_of(&of("on_marked_down: shutdown-sessions")).backends[0];
    assert!(b.shutdown_when_down && !b.shutdown_backups_when_up);
    let b = &proxy_of(&of("on_marked_up: shutdown-backup-sessions")).backends[0];
    assert!(!b.shutdown_when_down && b.shutdown_backups_when_up);
    assert!(errors(&of("on_marked_down: shutdown-backup-sessions"))[0].contains("shutdown-sessions"));
}
