//! `health.then`: the following connections of a check, decoded from YAML.

use std::net::IpAddr;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Action, CheckKind, Config, HealthCheck, LinkConnect, Proxy, TcpExpect, TcpStep};
use uniproxy_config::ConfigError;

fn route_src(src: &str) -> Result<HealthCheck, Vec<ConfigError>> {
    let c: Config = from_yaml(src, "t.yaml")?;
    let Action::Proxy(Proxy { health, .. }) = &c.sites[0].routes[0].action else { panic!("not a proxy") };
    Ok(health.clone())
}

/// A route whose `health` is `health`, on line 4 of the file.
fn route(health: &str) -> Result<HealthCheck, Vec<ConfigError>> {
    route_src(&format!("sites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n    health: {health}\n"))
}

fn listener_src(src: &str) -> Result<Config, Vec<ConfigError>> {
    from_yaml(src, "t.yaml")
}

/// Some error names `key` and sits on `line` with a column.
fn assert_error(errs: &[ConfigError], key: &str, line: usize) {
    assert!(
        errs.iter().any(|e| e.message.contains(key) && e.line == line && e.col >= 1),
        "no error on line {line} naming {key}: {errs:?}"
    );
}

/// Some error names `key` and has a position.
fn assert_error_naming(errs: &[ConfigError], key: &str) {
    assert!(
        errs.iter().any(|e| e.message.contains(key) && e.line >= 1 && e.col >= 1),
        "no error naming {key} with a position: {errs:?}"
    );
}

#[test]
fn a_check_without_then_has_no_links() {
    let h = route("{path: /up, every: 2s}").unwrap();
    assert_eq!(h.path.as_deref(), Some("/up"));
    assert!(h.then.is_empty());
}

#[test]
fn a_then_item_takes_connect_port_ssl_sni_and_its_own_path() {
    let h = route("{path: /, then: [{connect: {port: 8443, ssl: true, sni: api.test}, path: /ready}]}").unwrap();
    assert_eq!(h.path.as_deref(), Some("/"));
    assert_eq!(h.then.len(), 1);
    let link = &h.then[0];
    assert_eq!(
        link.connect,
        LinkConnect { port: Some(8443), tls: Some(true), sni: Some("api.test".into()), ..LinkConnect::default() }
    );
    assert_eq!(link.probe.kind, CheckKind::Http);
    assert_eq!(link.probe.path.as_deref(), Some("/ready"));
    assert!(link.probe.then.is_empty());
}

#[test]
fn an_empty_connect_map_is_the_bare_connect() {
    let h = route("{path: /, then: [{connect: {}}]}").unwrap();
    assert_eq!(h.then[0].connect, LinkConnect::default());
    assert_eq!(h.then[0].probe.path, None, "a connection alone makes no request");
}

#[test]
fn an_item_without_connect_is_a_connection_with_default_parameters() {
    let h = route("{path: /, then: [{path: /x}]}").unwrap();
    assert_eq!(h.then[0].connect, LinkConnect::default());
    assert_eq!(h.then[0].probe.path.as_deref(), Some("/x"));
}

#[test]
fn connect_default_alone_is_the_checks_own_parameters() {
    let h = route("{path: /, then: [{connect: {default: true}}]}").unwrap();
    assert_eq!(h.then[0].connect, LinkConnect { default: true, ..LinkConnect::default() });
}

#[test]
fn default_with_another_connect_key_is_an_error() {
    let errs = route_src("sites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n    health:\n      path: /\n      then:\n        - connect: {default: true, port: 8443}\n").unwrap_err();
    assert_error(&errs, "port", 7);
}

#[test]
fn alpn_h2_and_http_11_are_accepted() {
    for (text, want) in [("h2", "h2"), ("http/1.1", "http/1.1"), ("\"h2,http/1.1\"", "h2,http/1.1")] {
        let h = route(&format!("{{path: /, then: [{{connect: {{ssl: true, alpn: {text}}}}}]}}")).unwrap();
        assert_eq!(h.then[0].connect.alpn.as_deref(), Some(want));
    }
}

#[test]
fn a_name_in_alpn_that_is_none_is_rejected() {
    let errs = route("{path: /, then: [{connect: {ssl: true, alpn: \"h2, h1\"}}]}").unwrap_err();
    assert_error_naming(&errs, "h2, h1");
}

#[test]
fn alpn_without_tls_is_rejected() {
    let errs = route("{path: /, then: [{connect: {ssl: false, alpn: h2}}]}").unwrap_err();
    assert_error_naming(&errs, "alpn");
}

#[test]
fn http_probe_keys_of_an_item_decode_as_the_checks_own() {
    let h = route(
        "{path: /, then: [{connect: {port: 8080}, path: /login, method: HEAD, headers: {x-probe: yes}, expect: [{status: \"200-299\"}]}]}",
    )
    .unwrap();
    let p = &h.then[0].probe;
    assert_eq!(p.path.as_deref(), Some("/login"));
    assert_eq!(p.method, "HEAD");
    assert_eq!(p.headers, vec![("x-probe".to_string(), "yes".to_string())]);
    assert_eq!(p.expect.len(), 1);
}

#[test]
fn tcp_steps_of_an_item_in_a_tcp_listener() {
    let c = listener_src(
        "tcp:\n  - listen: \":5432\"\n    to: [\"10.0.0.1:5432\"]\n    health: {then: [{tcp: [{expect: {string: PONG}}]}]}\n",
    )
    .unwrap();
    let link = &c.tcp[0].pool.health.then[0];
    assert_eq!(link.probe.kind, CheckKind::Tcp);
    assert!(matches!(link.probe.tcp_steps.as_slice(), [TcpStep::Expect(TcpExpect::String(s), None, _)] if s == b"PONG"));
}

#[test]
fn a_request_key_without_a_path_is_an_error() {
    let errs = route("{path: /, then: [{connect: {port: 8080}, method: HEAD}]}").unwrap_err();
    assert_error_naming(&errs, "method");
}

#[test]
fn a_probe_key_of_another_kind_is_an_error() {
    let errs = route("{path: /, then: [{tcp: [{expect: {string: PONG}}]}]}").unwrap_err();
    assert_error_naming(&errs, "tcp");
    let errs = listener_src("tcp:\n  - listen: \":5432\"\n    to: [\"10.0.0.1:5432\"]\n    health: {then: [{path: /x}]}\n").unwrap_err();
    assert_error_naming(&errs, "path");
}

#[test]
fn a_whole_check_key_in_an_item_is_an_error_at_its_line() {
    let src = "sites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n    health:\n      path: /\n      then:\n        - connect: {port: 8443}\n          every: 1s\n";
    let errs = route_src(src).unwrap_err();
    assert_error(&errs, "every", 8);
}

#[test]
fn a_connect_key_at_the_top_of_an_item_is_an_error() {
    let errs = route("{path: /, then: [{port: 8443}]}").unwrap_err();
    assert_error_naming(&errs, "port");
}

#[test]
fn then_inside_then_is_an_error() {
    let errs = route("{path: /, then: [{then: [{connect: {}}]}]}").unwrap_err();
    assert_error_naming(&errs, "then");
}

#[test]
fn haproxy_connect_options_this_does_not_have_are_errors() {
    for key in ["linger", "proto"] {
        let errs = route(&format!("{{path: /, then: [{{{key}: true}}]}}")).unwrap_err();
        assert_error_naming(&errs, key);
    }
}

#[test]
fn an_unknown_connect_key_is_an_error() {
    let errs = route("{path: /, then: [{connect: {frob: 1}}]}").unwrap_err();
    assert_error_naming(&errs, "frob");
}

#[test]
fn an_empty_then_list_is_an_error() {
    let errs = route("{path: /, then: []}").unwrap_err();
    assert_error_naming(&errs, "then");
}

#[test]
fn then_is_read_in_named_checks_and_on_a_listener() {
    let src = "checks:\n  web: {path: /, then: [{connect: {port: 8443, ssl: true}}]}\nsites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n    health: web\n";
    let h = route_src(src).unwrap();
    assert_eq!(h.then[0].connect.port, Some(8443));
    let ip: IpAddr = "10.0.0.9".parse().unwrap();
    let c = listener_src(&format!(
        "tcp:\n  - listen: \":5432\"\n    to: [\"10.0.0.1:5432\"]\n    health: {{then: [{{connect: {{addr: {ip}}}}}]}}\n"
    ))
    .unwrap();
    assert_eq!(c.tcp[0].pool.health.then[0].connect.addr, Some(ip));
}

#[test]
fn the_example_of_the_docs_decodes() {
    let c = listener_src(
        "sites:\n  api.test:\n    to: [\"10.0.0.1:8080\"]\n    health:\n      path: /ready\n      then:\n        - connect: {port: 8443, ssl: true, sni: api.test}\n          path: /ready\ntcp:\n  - listen: \":5432\"\n    to: [\"10.0.0.1:5432\"]\n    health: {then: [{connect: {port: 5433, ssl: true}, tcp: [{expect: {string: PONG}}]}]}\n",
    )
    .unwrap();
    let Action::Proxy(p) = &c.sites[0].routes[0].action else { panic!("not a proxy") };
    assert_eq!(p.health.then[0].connect.port, Some(8443));
    assert_eq!(p.health.then[0].probe.path.as_deref(), Some("/ready"));
    assert_eq!(c.tcp[0].pool.health.then[0].connect.port, Some(5433));
    assert_eq!(c.tcp[0].pool.health.then[0].probe.tcp_steps.len(), 1);
}

/// What says how the connection of a check is made stands also at the check itself.
#[test]
fn the_first_connection_has_its_port_and_protocols_too() {
    let h = route("{path: /, tls: true, alpn: \"h2,x-1\", port_expr: \"var(check.p)\", send_comment: no way, reuse: true}").unwrap();
    assert_eq!((h.alpn.as_deref(), h.port_expr.as_deref()), (Some("h2,x-1"), Some("var(check.p)")));
    assert_eq!((h.send_comment.as_deref(), h.reuse), (Some("no way"), true));
    for (text, why) in [
        ("{path: /, port: 80, port_expr: int(1)}", "port и port_expr вместе"),
        ("{path: /, alpn: \"h2,,x\"}", "через запятую"),
        ("{path: /, alpn: \"\"}", ""),
        ("{path: /, reuse: true, then: [{path: /b}]}", "reuse и then"),
        ("{type: tcp, reuse: true}", "reuse задаётся только для вида http"),
        ("{path: /, then: [{path: /b, reuse: true}]}", "для всей проверки"),
        ("{path: /, then: [{path: /b, alpn: h2}]}", "внутри connect"),
        ("{tcp: [{expect: {string: a}, comment: b}]}", "только у send"),
        ("{tcp: [{comment: b}]}", "одним ключом"),
    ] {
        let e = format!("{:?}", route(text).unwrap_err());
        assert!(e.contains(why), "{text}: {e}");
    }
    let tcp = route("{tcp: [{send: a, comment: b}, {send_binary: \"00\"}]}").unwrap().tcp_steps;
    assert_eq!(tcp, [TcpStep::Comment("b".into()), TcpStep::Send(b"a".to_vec()), TcpStep::Send(vec![0])]);
}
