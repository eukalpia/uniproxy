//! `maxconnrate` and its like of the global section, and the limits of a frontend.

use crate::common;
use common::*;
use uniproxy_config::model::{ByteSize, Limits};

fn http(global: &str, front: &str) -> String {
    format!("global\n    {global}\ndefaults\n    mode http\nfrontend web\n    bind :8080\n    {front}\n    default_backend app\nbackend app\n    server s1 10.0.0.1:8080\n")
}

#[test]
fn rates_of_the_process_become_limits() {
    let global = "maxconnrate 1000\n    maxsessrate 900\n    maxsslrate 200\n    maxsslconn 70\n    maxcomprate 512\n    maxcompcpuusage 80\n    maxzlibmem 3\n    maxpipes 500\n    tune.peers.max-updates-at-once 50";
    let (cfg, d) = ok(&http(global, ""));
    let expected = Limits {
        max_connections_per_second: 1000,
        max_sessions_per_second: 900,
        max_tls_per_second: 200,
        max_tls_connections: Some(70),
        max_compression_rate: Some(ByteSize(512 << 10)),
        max_compression_cpu: 80,
        max_compressions: 10,
        max_pipes: Some(500),
        peers_max_updates: 50,
        ..Limits::default()
    };
    assert_eq!(cfg.limits, expected);
    assert!(d.iter().all(|d| d.line > 10 || d.line == 0), "{d:#?}");
}

#[test]
fn without_splice_there_are_no_pipes_whatever_else_is_said() {
    for global in ["nosplice", "maxpipes 0", "nosplice\n    maxpipes 100", "maxpipes 100\n    nosplice"] {
        let (cfg, _) = ok(&http(global, ""));
        assert_eq!(cfg.limits.max_pipes, Some(0), "{global}");
    }
    assert_eq!(ok(&http("maxconn 100", "")).0.limits.max_pipes, None);
}

#[test]
fn the_queue_of_the_listeners_says_how_connections_are_spread() {
    use uniproxy_config::model::SpreadConnections::*;
    let how = |global: &str| ok(&http(global, "")).0.limits.spread_connections;
    assert_eq!(["on", "fair", "off"].map(|v| how(&format!("tune.listener.multi-queue {v}"))), [Load, Even, Off]);
    assert_eq!(how("maxconn 100"), Load);
    assert!(has_error(&fail(&http("tune.listener.multi-queue maybe", "")), 2, "on, fair или off"));
}

#[test]
fn zero_is_no_limit() {
    let global = "maxconnrate 0\n    maxsessrate 0\n    maxsslrate 0\n    maxsslconn 0\n    maxcomprate 0\n    maxzlibmem 0";
    let (cfg, _) = ok(&http(global, "maxconn 0\n    rate-limit sessions 0"));
    assert_eq!(cfg.limits, Limits::default());
    assert_eq!(cfg.listen.http_opts.max_connections, None);
    assert_eq!(cfg.listen.http_opts.max_connections_per_second, None);
}

#[test]
fn limits_of_a_frontend_go_to_its_listener() {
    let (cfg, _) = ok(&http("maxconn 5000", "maxconn 300\n    rate-limit sessions 40"));
    assert_eq!(cfg.limits.max_connections, 5000);
    let web = &cfg.listen.http_opts;
    assert_eq!((web.max_connections, web.max_connections_per_second), (Some(300), Some(40)));

    let tcp = "listen db\n    mode tcp\n    bind :5432\n    maxconn 0\n    rate-limit sessions 9\n    server a 10.0.0.1:5432\n";
    let (cfg, _) = ok(tcp);
    assert_eq!((cfg.tcp[0].max_connections, cfg.tcp[0].max_connections_per_second), (100_000, Some(9)));
}

#[test]
fn bad_values_are_errors_at_their_line() {
    for bad in ["maxconnrate many", "maxsslrate", "maxsessrate 1 2", "maxcomprate 5k"] {
        let d = fail(&http(bad, ""));
        assert!(has_error(&d, 2, bad.split(' ').next().unwrap()), "{bad}: {d:#?}");
    }
    let d = fail(&http("maxconn 5", "rate-limit requests 5"));
    assert!(has_error(&d, 7, "rate-limit"), "{d:#?}");
    let (cfg, d) = ok(&http("maxcompcpuusage 250", ""));
    assert_eq!(cfg.limits.max_compression_cpu, 100);
    assert!(d.iter().any(|d| d.line == 2), "{d:#?}");
}

#[test]
fn the_maxconn_of_a_bind_is_the_limit_of_its_listener_within_the_frontends() {
    let src = "defaults\n    mode http\nfrontend web\n    bind :8080 maxconn 7\n    default_backend app\nbackend app\n    server s1 10.0.0.1:8080\n\
               listen db\n    mode tcp\n    maxconn 50\n    bind :5432 maxconn 9\n    bind :5433 maxconn 90\n    server d1 10.0.0.2:5432\n";
    let (cfg, _) = ok(src);
    assert_eq!(cfg.listen.http_opts.max_connections, Some(7));
    assert_eq!(cfg.tcp.iter().map(|t| t.max_connections).collect::<Vec<_>>(), [9, 50]);
}
