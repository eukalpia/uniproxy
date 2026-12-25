//! `dns`, and backends whose name stands for several servers.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(dns: &str, to: &str) -> Result<Config, String> {
    let src = format!("{dns}\ntcp:\n  - listen: \":1\"\n    to: [{to}]\n");
    from_yaml(&src, "t.yaml").map_err(|e| format!("{e:?}"))
}

fn dns(block: &str) -> Dns {
    load(&format!("dns: {block}"), "\"a:1\"").unwrap_or_else(|e| panic!("{block}: {e}")).dns
}

fn backend(to: &str) -> Backend {
    load("", to).unwrap_or_else(|e| panic!("{to}: {e}")).tcp[0].pool.backends[0].clone()
}

fn name(host: &str, port: u16) -> Address {
    Address::Name { host: host.into(), port }
}

#[test]
fn without_the_block_the_system_is_asked() {
    let c = load("", "\"a:1\"").unwrap();
    assert_eq!((c.dns.main.servers.clone(), c.dns.main.every, c.dns.zones.len()), (None, Duration::from_secs(10), 0));
}

#[test]
fn a_zone_takes_the_rest_from_the_main_block() {
    let d = dns("{servers: [10.0.0.2, \"10.0.0.3:5353\", \"::1\", \"[::2]:54\"], every: 5s, prefer: ipv6, hold: {nx: 30s}, zones: {.Consul: {servers: 127.0.0.1, every: 1s}, corp.example: {servers: system}}}");
    let addrs = |r: &Resolver| r.servers.iter().flatten().map(|a| a.to_string()).collect::<Vec<_>>();
    assert_eq!(addrs(&d.main), ["10.0.0.2:53", "10.0.0.3:5353", "[::1]:53", "[::2]:54"]);
    let (zone, consul) = &d.zones[0];
    assert_eq!((zone.as_str(), addrs(consul), consul.every), ("consul", vec!["127.0.0.1:53".to_string()], Duration::from_secs(1)));
    assert_eq!((consul.prefer, consul.hold.nx, consul.hold.other), (IpFamily::V6, Some(Duration::from_secs(30)), None));
    assert_eq!((d.zones[1].1.servers.clone(), d.zones[1].1.every), (None, Duration::from_secs(5)));
}

#[test]
fn hold_forever_undoes_what_the_main_block_says() {
    let d = dns("{hold: {nx: 1s, obsolete: 3s}, zones: {a: {servers: system, hold: {nx: forever}}}}");
    assert_eq!(d.zones[0].1.hold, DnsHold { obsolete: Duration::from_secs(3), valid: Duration::from_secs(10), ..DnsHold::default() });
}

#[test]
fn named_resolvers_are_asked_by_do_resolve() {
    let c = load("resolvers:\n  mydns:\n    servers: [\"10.0.0.9\"]\n    timeout: 2s\n    hold: {valid: 3s}\n", "\"a:1\"").unwrap();
    let (name, r) = &c.resolvers[0];
    assert_eq!((name.as_str(), r.timeout, r.hold.valid, r.attempts), ("mydns", Duration::from_secs(2), Duration::from_secs(3), 3));
    assert_eq!(r.servers.as_deref(), Some(&["10.0.0.9:53".parse().unwrap()][..]));
}

#[test]
fn named_resolvers_need_servers() {
    for block in ["resolvers:\n  mydns:\n    timeout: 1s\n", "resolvers:\n  mydns:\n    servers: system\n"] {
        let err = load(block, "\"a:1\"").unwrap_err();
        assert!(err.contains("servers"), "{err}");
    }
}

#[test]
fn mistakes_are_named() {
    for (block, says) in [
        ("{servers: [dns.example]}", "неверный адрес DNS-сервера"),
        ("{servers: [\"10.0.0.1:0\"]}", "неверный адрес DNS-сервера"),
        ("{servers: []}", "пуст"),
        ("{attempts: 0}", "вне диапазона"),
        ("{packet_size: 100}", "вне диапазона"),
        ("{prefer: v4}", "ipv4 или ipv6"),
        ("{hold: {nx: never}}", "never"),
        ("{zones: {consul: {every: 1s}}}", "нет servers"),
        ("{zones: {\"a..b\": {servers: system}}}", "неверное имя зоны"),
        ("{resolvers: system}", "resolvers"),
    ] {
        let e = load(&format!("dns: {block}"), "\"a:1\"").expect_err(block);
        assert!(e.contains(says), "{block}: {e}");
    }
}

#[test]
fn a_name_may_stand_for_several_servers() {
    let b = backend("{addr: \"app:80\", replicas: 20}");
    assert_eq!((b.addr, b.replicas), (name("app", 80), Replicas::Addresses(20)));
    assert_eq!(backend("\"my_app:80\"").addr, name("my_app", 80));
}

#[test]
fn a_name_with_underscores_and_no_port_is_an_srv_name() {
    let b = backend("_http._tcp.App.consul");
    assert_eq!((b.addr, b.replicas), (name("_http._tcp.app.consul", 0), Replicas::Records(10)));
    let b = backend("{addr: \"https://_http._tcp.app\", replicas: 3}");
    assert_eq!((b.addr, b.replicas, b.tls), (name("_http._tcp.app", 0), Replicas::Records(3), true));
}

#[test]
fn what_names_one_server_does_not_go_with_several() {
    for (to, says) in [
        ("{addr: \"10.0.0.1:80\", replicas: 2}", "только с именем"),
        ("{addr: \"app:80\", replicas: 2, name: a}", "name называет один сервер"),
        ("{addr: _http._tcp.app, cookie: a}", "cookie называет один сервер"),
        ("{addr: \"app:80\", replicas: 0}", "вне диапазона"),
        ("{addr: \"app:80\", replicas: 1001}", "вне диапазона"),
        ("_http._tcp..app", "неверное имя SRV"),
    ] {
        let e = load("", to).expect_err(to);
        assert!(e.contains(says), "{to}: {e}");
    }
}
