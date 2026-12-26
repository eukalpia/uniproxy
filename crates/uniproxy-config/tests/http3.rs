//! `listen.http3` and `limits.http3`.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Address, Advertise, Config, Congestion, Http3, ListenOptions};

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

fn load(yaml: &str) -> Config {
    from_yaml(&format!("{yaml}{SITE}"), "t.yaml").unwrap_or_else(|e| panic!("{yaml}: {e:?}"))
}

/// The line of the first error and what it says.
fn refused(yaml: &str) -> (usize, String) {
    let errs = from_yaml(&format!("{yaml}{SITE}"), "t.yaml").unwrap_err();
    let e = &errs[0];
    (e.line as usize, e.message.clone())
}

#[test]
fn it_is_off_unless_asked_for() {
    assert_eq!(load("").listen.http3, None);
    assert_eq!(load("listen: {http3: off}\n").listen.http3, None);
    assert_eq!(load("").limits.http3, Http3::default());
}

#[test]
fn it_listens_where_https_does_unless_told_otherwise() {
    let of = |listen: &str| load(&format!("listen:\n{listen}")).listen.http3.unwrap();
    let port = |port| Address::Any { port };
    assert_eq!(of("  http3: on\n").address, port(443));
    assert_eq!(of("  http3: on\n  https: :8443\n").address, port(8443));
    assert_eq!(of("  http3: :9443\n").address, port(9443));
    assert_eq!(of("  http3: 10.0.0.1:443\n").address, Address::Ip("10.0.0.1:443".parse().unwrap()));

    // With the address goes the network, but nothing that is for TCP.
    let https = "  https: {address: \"[::]:443\", v4v6: true, interface: eth0, backlog: 10, tfo: true}\n";
    let network = ListenOptions { v4v6: true, interface: Some("eth0".into()), ..ListenOptions::default() };
    assert_eq!(of(&format!("{https}  http3: on\n")).opts, network);
    assert_eq!(of(&format!("{https}  http3: {{v6only: true}}\n")).opts, ListenOptions { v4v6: false, v6only: true, ..network.clone() });
    assert_eq!(of(&format!("{https}  http3: :443\n")).opts, ListenOptions::default());
    assert_eq!(of(&format!("{https}  http3: {{address: \":443\", transparent: true}}\n")).opts, ListenOptions { transparent: true, ..ListenOptions::default() });
}

#[test]
fn it_is_advertised_with_its_port_or_another_or_not_at_all() {
    let of = |v: &str| load(&format!("listen: {{http3: {{{v}}}}}\n")).listen.http3.unwrap().advertise;
    assert_eq!(of(""), Advertise::Own);
    assert_eq!(of("advertise: on"), Advertise::Own);
    assert_eq!(of("advertise: off"), Advertise::Off);
    assert_eq!(of("advertise: 443"), Advertise::Port(443));
    assert!(refused("listen:\n  http3:\n    advertise: 70000\n").1.contains("advertise"));
}

#[test]
fn what_cannot_be_is_refused_at_its_line() {
    let (line, message) = refused("listen:\n  https: off\n  http3: on\n");
    assert!(line == 3 && message.contains("listen.https"), "{line}: {message}");
    for (yaml, at) in [
        ("listen:\n  https: unix:/run/s.sock\n  http3: on\n", 3),
        ("listen:\n  http3: unix:/run/s.sock\n", 2),
        ("listen:\n  http3: {proxy_protocol: accept}\n", 2),
        ("listen:\n  http3: {v4v6: true, v6only: true}\n", 2),
    ] {
        assert_eq!(refused(yaml).0, at, "{yaml}");
    }
}

/// UDP and TCP have ports of their own.
#[test]
fn its_port_is_taken_only_for_datagrams() {
    let logs = |bind: &str| format!("listen: {{http3: on}}\nlog_forwards:\n  l:\n    {bind}: \"127.0.0.1:443\"\n    log: \"udp:127.0.0.1:514\"\n");
    let (line, message) = refused(&logs("dgram_bind"));
    assert!(line == 4 && message.contains("443"), "{line}: {message}");
    load("listen: {http: \":81\", http3: \":81\"}\n");
}

#[test]
fn the_limits_have_bounds() {
    let c = load(
        "limits:\n  http3: {max_streams: 250, max_total_streams: 9000, stream_window: 1m, connection_window: 4m, send_window: 2m, idle_timeout: 1m, congestion: bbr, retry_from: 0, retry_from_total: 300, send_memory: 6g, max_handshakes: 50, max_resets_per_second: 10, stateless_resets_per_second: 200, glitches_threshold: 7, migration: false, segmentation: false, websocket: false}\n",
    );
    let wanted = Http3 {
        max_streams: 250,
        max_total_streams: Some(9000),
        stream_window: 1 << 20,
        connection_window: 4 << 20,
        send_window: 2 << 20,
        idle_timeout: Duration::from_secs(60),
        congestion: Congestion::Bbr,
        retry_from: 0,
        retry_from_total: Some(300),
        send_memory: Some(6 << 30),
        max_handshakes: 50,
        max_resets_per_second: 10,
        stateless_resets_per_second: Some(200),
        glitches_threshold: 7,
        migration: false,
        segmentation: false,
        websocket: false,
    };
    assert_eq!(c.limits.http3, wanted);
    for bad in ["max_streams: 0", "stream_window: 8m", "connection_window: 32m", "send_window: 1k", "idle_timeout: 500ms", "idle_timeout: 1h", "congestion: vegas", "max_handshakes: 0", "max_resets_per_second: 1001", "glitches_threshold: 0", "stream: 1"] {
        assert_eq!(refused(&format!("limits:\n  http3:\n    {bad}\n")).0, 3, "{bad}");
    }
}
