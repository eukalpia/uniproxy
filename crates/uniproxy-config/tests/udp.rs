//! The `udp` block: what it takes, what it makes of the defaults, and what it refuses.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(src: &str) -> Config {
    from_yaml(src, "config.yaml").unwrap_or_else(|list| panic!("{src}\n{}", list.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n")))
}

fn errors(src: &str) -> String {
    match from_yaml(src, "config.yaml") {
        Ok(_) => String::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"),
    }
}

/// A listener with these keys more.
fn with(more: &str) -> String {
    format!("udp:\n  - listen: \"127.0.0.1:53\"\n    to: [\"10.0.0.1:53\", \"10.0.0.2:53\"]\n{more}")
}

#[test]
fn a_listener_alone_is_a_configuration_and_the_defaults_are_those_of_udp() {
    let c = load("udp:\n  - {listen: \":53\", to: \"10.0.0.1:53\"}\n");
    let [u] = &c.udp[..] else { panic!("{:?}", c.udp) };
    assert_eq!((u.timeout, u.responses, u.max_sessions, u.max_sessions_per_client), (Duration::from_secs(60), None, None, None));
    assert_eq!((u.base.listen.clone(), u.base.pool.balance.clone()), (Address::Any { port: 53 }, Balance::RoundRobin));
    assert!(!u.base.pool.health.enabled, "a connection to a port of UDP says nothing");
    assert!(u.base.logging.on && c.tcp.is_empty());
    assert_eq!(c.streams().count(), 1);
}

#[test]
fn all_keys_are_taken() {
    let c = load(&with(
        "    name: dns\n    balance: source\n    hash: {method: consistent}\n    timeout: 5s\n    responses: 1\n    max_sessions: 1000\n    max_sessions_per_client: 900\n    \
         send_proxy: v2\n    server_socket: {source: 10.0.0.9}\n    allbackups: true\n    server_state: off\n    acls: {bad: \"src 10.0.0.0/8\"}\n    \
         tcp_request: [\"connection reject if bad\"]\n    health: {dns: example.org, every: 1s}\n    dontlog_normal: true\n    id: 7\n    guid: dns-1\n",
    ));
    let u = &c.udp[0];
    assert_eq!((u.name.as_deref(), u.timeout, u.responses, u.max_sessions, u.max_sessions_per_client), (Some("dns"), Duration::from_secs(5), Some(1), Some(1000), Some(900)));
    assert_eq!((u.base.ident.id, &u.base.pool.balance, u.base.pool.backends.len()), (7, &Balance::Source, 2));
    assert_eq!(u.base.pool.health.kind, CheckKind::Dns { name: "example.org".into() });
    assert!(u.base.pool.health.enabled && u.base.logging.dontlog_normal);
    assert!(u.base.pool.backends.iter().all(|b| b.send_proxy == ProxyProtocol::V2));
}

#[test]
fn the_numbers_go_on_after_those_of_tcp() {
    let c = load("tcp:\n  - {listen: \":25\", to: \"10.0.0.1:25\"}\nudp:\n  - {listen: \":53\", to: \"10.0.0.1:53\"}\n  - {listen: \":54\", to: [\"10.0.0.1:53\", \"10.0.0.2:53\"]}\n");
    assert_eq!(c.streams().map(|t| t.ident.id).collect::<Vec<_>>(), [2, 3, 4]);
    assert_eq!(c.udp[1].base.pool.backends.iter().map(|b| b.id).collect::<Vec<_>>(), [1, 2]);
}

/// The share of one client: a company behind one address does not meet it.
#[test]
fn one_client_may_have_a_quarter_and_never_less_than_a_thousand() {
    let of = |more: &str, sessions| load(&with(more)).udp[0].per_client(sessions);
    assert_eq!(of("", UdpListener::DEFAULT_SESSIONS), 16_384);
    assert_eq!(of("", 2000), 1024);
    assert_eq!(of("", 100), 100);
    assert_eq!(of("    max_sessions_per_client: 3\n", 2000), 3);
}

#[test]
fn checks_say_what_they_send_and_expect() {
    let kind = |health: &str| load(&with(&format!("    health: {health}\n"))).udp[0].base.pool.health.kind.clone();
    assert_eq!(
        kind(r#"{udp: {send: 'ping\n', begins_binary: "70 6f", contains: ng}}"#),
        CheckKind::Udp { send: b"ping\n".to_vec(), begins: b"po".to_vec(), contains: b"ng".to_vec() }
    );
    assert_eq!(kind("{type: dns, dns: .}"), CheckKind::Dns { name: ".".into() });
    // Those of TCP go to another port.
    assert_eq!(kind("{port: 8080, path: /healthz}"), CheckKind::Http);
    assert_eq!(kind("{port: 853}"), CheckKind::Tcp);
}

#[test]
fn what_udp_does_not_have_is_an_error_with_its_place() {
    for (more, line, says) in [
        ("    timeouts: {idle: 5s}\n", 4, "неизвестный ключ \"timeouts\""),
        ("    responses: -1\n", 4, "responses"),
        ("    max_sessions: 0\n", 4, "max_sessions"),
        ("    max_sessions: 10\n    max_sessions_per_client: 11\n", 2, "больше max_sessions"),
        ("    send_proxy: v1\n", 2, "только v2"),
        ("    balance: uri\n", 4, "недопустима"),
        ("    balance: rdp-cookie\n", 2, "rdp-cookie"),
        ("    name: \"a b\"\n", 4, "неверное имя"),
        ("    server_socket: {tfo: true}\n", 2, "source, transparent и interface"),
        ("    tcp_request: [\"content reject\"]\n", 4, "только правила connection"),
        ("    tcp_request: [\"connection expect-proxy layer4\"]\n", 4, "expect-proxy"),
        ("    health: {every: 5s}\n", 4, "нет проверки по умолчанию"),
        ("    health: {type: udp}\n", 4, "требует блок udp"),
        ("    health: {type: dns}\n", 4, "требует имя"),
        ("    health: {udp: {contains: x}}\n", 4, "нет send"),
        ("    health: {udp: {send: a, send_binary: \"00\"}}\n", 4, "вместе не задаются"),
        ("    health: {udp: {send_binary: \"0\"}}\n", 4, "odd number"),
        ("    health: {dns: \"a..b\"}\n", 4, "не имя DNS"),
        ("    health: {dns: a.b, tls: true}\n", 4, "нет tls"),
        ("    health: {dns: a.b, udp: {send: x}}\n", 4, "вместе не задаются"),
        ("    health: {type: tcp, dns: a.b}\n", 4, "только для вида dns"),
    ] {
        let said = errors(&with(more));
        assert!(said.contains(says) && said.contains(&format!("config.yaml:{line}:")), "{more}{said}");
    }
    for (to, says) in [("https://10.0.0.1:443", "TLS поверх UDP нет"), ("unix:/run/a.sock", "у unix-сокета нет UDP"), ("h2c://10.0.0.1:80", "о HTTP")] {
        let said = errors(&format!("udp:\n  - listen: \":53\"\n    to: [\"{to}\"]\n"));
        assert!(said.contains(says), "{to}: {said}");
    }
    for (listen, says) in [("unix:/run/a.sock", "только :порт или IP:порт"), ("{address: \":53\", backlog: 10}", "нет параметра backlog")] {
        let said = errors(&format!("udp:\n  - listen: {listen}\n    to: [\"10.0.0.1:53\"]\n"));
        assert!(said.contains(says), "{listen}: {said}");
    }
    assert!(errors("udp: []\n").contains("список udp пуст"));
    assert!(errors("udp:\n  - {listen: \":53\"}\n").contains("to"));
}

#[test]
fn a_port_of_udp_has_one_owner_and_that_of_tcp_is_another() {
    let two = "udp:\n  - {listen: \":53\", to: \"10.0.0.1:53\"}\n  - {listen: \"127.0.0.1:53\", to: \"10.0.0.1:53\"}\n";
    assert!(errors(two).contains("порт 53 уже занят"));
    let log = "log_forwards:\n  a: {dgram_bind: [\":514\"], log: [\"udp@10.0.0.9:514 local0\"]}\nudp:\n  - {listen: \":514\", to: \"10.0.0.1:514\"}\n";
    assert!(errors(log).contains("порт 514 уже занят"));
    let http3 = "listen: {http3: on}\nsites:\n  a.test: {to: \"10.0.0.1:80\"}\nudp:\n  - {listen: \":443\", to: \"10.0.0.1:443\"}\n";
    assert!(errors(http3).contains("порт 443 уже занят"), "{}", errors(http3));
    load("tcp:\n  - {listen: \":53\", to: \"10.0.0.1:53\"}\nudp:\n  - {listen: \":53\", to: \"10.0.0.1:53\"}\n");
    let names = "udp:\n  - {name: a, listen: \":53\", to: \"10.0.0.1:53\"}\n  - {name: a, listen: \":54\", to: \"10.0.0.1:53\"}\n";
    assert!(errors(names).contains("уже есть"));
}
