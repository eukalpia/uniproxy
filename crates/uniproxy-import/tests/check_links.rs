//! `connect` in a check list: each later connect is a link (`health.then`) with its options; the
//! first connect is the check's own connection. The rules that belong to a connection go with it.

use crate::common::*;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

fn http_app(backend: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend}    server s1 10.0.0.1:8080 check\n"
    )
}

fn tcp_app(backend: &str) -> String {
    format!(
        "frontend mail\n\
         \x20   bind :2525\n\
         \x20   mode tcp\n\
         \x20   default_backend mx\n\
         backend mx\n\
         \x20   mode tcp\n\
         {backend}    server m1 10.0.0.5:25 check\n"
    )
}

fn health_of(src: &str, host: &str) -> HealthCheck {
    let (cfg, _) = ok(src);
    if host.is_empty() {
        return cfg.tcp[0].pool.health.clone();
    }
    only_proxy(&cfg, host).health
}

fn http_health(backend: &str) -> HealthCheck {
    health_of(&http_app(backend), "a.example.com")
}

fn tcp_health(backend: &str) -> HealthCheck {
    health_of(&tcp_app(backend), "")
}

fn line_of(src: &str, start: &str) -> usize {
    src.lines().position(|l| l.starts_with(start)).unwrap() + 1
}

fn var(name: &str, value: &str) -> VarAction {
    VarAction::Set { name: name.into(), conds: Vec::new(), value: VarValue::Expr(value.into()) }
}

fn status(code: u16) -> HttpRule {
    HttpRule { negate: false, test: HttpTest::Status(vec![(code, code)]), comment: None, opts: ExpectOpts::default() }
}

#[test]
fn a_later_connect_is_a_link_with_its_options() {
    // The documented shape (configuration.txt, http-check connect): the implicit send becomes
    // the first explicit one, so the first connection is the check's own.
    let h = http_health(
        "    option httpchk GET /up\n\
         \x20   http-check connect\n\
         \x20   http-check send meth GET uri /up\n\
         \x20   http-check expect status 200\n\
         \x20   http-check connect port 8443 ssl sni a.example.net alpn h2 send-proxy comment tls-part\n\
         \x20   http-check send meth GET uri /x\n\
         \x20   http-check expect status 204\n",
    );
    assert_eq!(h.then.len(), 1);
    let link = &h.then[0];
    assert_eq!(
        link.connect,
        LinkConnect {
            default: false,
            port: Some(8443),
            port_expr: None,
            addr: None,
            tls: Some(true),
            sni: Some("a.example.net".into()),
            alpn: Some("h2".into()),
            send_proxy: Some(true),
            socks4: None,
            comment: Some("tls-part".into()),
        }
    );
    assert_eq!(link.probe.kind, CheckKind::Http);
    assert_eq!(link.probe.path.as_deref(), Some("/x"));
    assert_eq!(link.probe.expect, vec![status(204)]);
    assert_eq!(h.expect, vec![status(200)]);
    assert_eq!(h.path.as_deref(), Some("/up"));
}

#[test]
fn a_connect_without_ssl_is_plain_text_as_in_haproxy() {
    // tcpcheck.c: TCPCHK_OPT_SSL decides the transport of an explicit connect; only `default`
    // takes the check's own. So a bare connect is plain even where the server checks with TLS.
    let h = tcp_health("    option tcp-check\n    tcp-check connect\n    tcp-check send PING\n");
    assert_eq!((h.tls, h.send_proxy), (Some(false), Some(false)));
    assert!(h.then.is_empty());
    assert_eq!(h.tcp_steps, vec![TcpStep::Send(b"PING".to_vec())]);
}

#[test]
fn the_first_connect_is_the_checks_own_connection() {
    let h = tcp_health(
        "    option tcp-check\n\
         \x20   tcp-check connect port 2525 ssl sni mx.example\n\
         \x20   tcp-check send PING\n\
         \x20   tcp-check expect string +PONG\n",
    );
    assert_eq!((h.port, h.tls, h.sni.as_deref()), (Some(2525), Some(true), Some("mx.example")));
    assert!(h.then.is_empty());
    assert_eq!(h.tcp_steps.len(), 2);
}

#[test]
fn a_list_without_connect_has_an_implicit_first_connection() {
    let h = tcp_health("    option tcp-check\n    tcp-check send PING\n    tcp-check expect string +PONG\n");
    assert_eq!((h.port, h.tls, h.send_proxy), (None, None, None));
    assert!(h.then.is_empty());
    assert_eq!(h.tcp_steps.len(), 2);
}

#[test]
fn tcp_connects_after_a_connect_are_links_with_their_steps() {
    let h = tcp_health(
        "    option tcp-check\n\
         \x20   tcp-check connect\n\
         \x20   tcp-check send HELO\n\
         \x20   tcp-check expect string 250\n\
         \x20   tcp-check connect port 465 ssl sni mx.example\n\
         \x20   tcp-check send QUIT\n\
         \x20   tcp-check expect string 221\n",
    );
    assert_eq!(h.then.len(), 1);
    let link = &h.then[0];
    assert_eq!((link.connect.port, link.connect.tls, link.connect.sni.as_deref()), (Some(465), Some(true), Some("mx.example")));
    assert_eq!(link.probe.kind, CheckKind::Tcp);
    assert_eq!(link.probe.tcp_steps.len(), 2);
    assert_eq!(h.tcp_steps.len(), 2);
}

#[test]
fn a_connect_with_default_alone_takes_the_checks_own_parameters() {
    let h = http_health(
        "    http-check connect\n\
         \x20   http-check send meth GET uri /a\n\
         \x20   http-check expect status 200\n\
         \x20   http-check connect default\n\
         \x20   http-check send uri /b\n\
         \x20   http-check expect status 204\n",
    );
    assert_eq!(h.then.len(), 1);
    assert_eq!(h.then[0].connect, LinkConnect { default: true, ..LinkConnect::default() });
    assert_eq!(h.then[0].probe.path.as_deref(), Some("/b"));
}

#[test]
fn send_expect_connect_send_expect_gives_two_links_in_order() {
    let h = http_health(
        "    option httpchk GET /a\n\
         \x20   http-check connect\n\
         \x20   http-check send meth GET uri /a\n\
         \x20   http-check expect status 200\n\
         \x20   http-check connect port 8443 ssl\n\
         \x20   http-check send meth POST uri /b\n\
         \x20   http-check expect status 201\n",
    );
    assert_eq!((h.path.as_deref(), h.method.as_str()), (Some("/a"), "GET"));
    assert_eq!(h.then.len(), 1);
    let link = &h.then[0];
    assert_eq!((link.connect.port, link.connect.tls), (Some(8443), Some(true)));
    assert_eq!((link.probe.path.as_deref(), link.probe.method.as_str()), (Some("/b"), "POST"));
    assert_eq!(link.probe.expect, vec![status(201)]);
}

#[test]
fn option_httpchk_is_merged_with_the_first_explicit_send() {
    // tcpcheck.c: the explicit send takes the fields it names and keeps the others of the
    // implicit one, so the check still has one request.
    let h = http_health("    option httpchk POST /up\n    http-check send hdr X-Probe yes\n");
    assert_eq!((h.method.as_str(), h.path.as_deref()), ("POST", Some("/up")));
    assert_eq!(h.headers, [("X-Probe".to_string(), "yes".to_string())]);
    assert!(h.then.is_empty());
}

#[test]
fn an_explicit_send_replaces_the_implicit_uri_and_method() {
    let h = http_health("    option httpchk GET /up\n    http-check send meth HEAD uri /health\n    http-check expect status 200\n");
    assert_eq!((h.method.as_str(), h.path.as_deref()), ("HEAD", Some("/health")));
    assert!(h.then.is_empty());
}

#[test]
fn set_var_before_a_send_goes_to_the_link_of_that_send() {
    // Without option httpchk, the first explicit send is the request of the implicit connection.
    let h = http_health(
        "    http-check connect\n\
         \x20   http-check send meth GET uri /up\n\
         \x20   http-check expect status 200\n\
         \x20   http-check connect port 8443\n\
         \x20   http-check set-var(check.n) int(1)\n\
         \x20   http-check send uri /b\n\
         \x20   http-check expect status 204\n",
    );
    assert!(h.vars.is_empty());
    assert_eq!(h.then[0].probe.vars, vec![var("check.n", "int(1)")]);
}

#[test]
fn set_var_between_expects_and_the_next_connect_goes_to_the_next_link() {
    let h = http_health(
        "    http-check connect\n\
         \x20   http-check send meth GET uri /up\n\
         \x20   http-check expect status 200\n\
         \x20   http-check set-var(check.n) int(1)\n\
         \x20   http-check connect port 8443\n\
         \x20   http-check send uri /b\n\
         \x20   http-check expect status 204\n",
    );
    assert!(h.vars.is_empty());
    assert_eq!(h.then.len(), 1);
    assert_eq!(h.then[0].probe.vars, vec![var("check.n", "int(1)")]);
}

#[test]
fn set_var_after_the_last_expect_is_a_warning_at_its_line() {
    let src = http_app(
        "    option httpchk GET /up\n\
         \x20   http-check expect status 200\n\
         \x20   http-check set-var(check.n) int(1)\n",
    );
    let (_, d) = ok(&src);
    let line = line_of(&src, "    http-check set-var");
    assert!(has_warning(&d, line, "no request follows it"), "{d:#?}");
}

#[test]
fn set_var_in_a_tcp_list_stays_in_its_steps() {
    let h = tcp_health("    option tcp-check\n    tcp-check set-var(check.x) int(1)\n    tcp-check send PING\n");
    assert_eq!(h.tcp_steps[0], TcpStep::Var(var("check.x", "int(1)")));
}

#[test]
fn a_simple_check_has_no_then_in_its_yaml() {
    let c = conv(&http_app("    option httpchk GET /up\n    http-check expect status 200,201\n"));
    let yaml = c.yaml.expect("YAML");
    assert!(!yaml.contains("then"), "{yaml}");
    assert!(health_of(&http_app("    option httpchk GET /up\n"), "a.example.com").then.is_empty());
}

#[test]
fn proto_is_an_error_in_a_tcp_list_and_linger_is_what_we_do_anyway() {
    let connect = |options: &str| tcp_health(&format!("    option tcp-check\n    tcp-check connect{options}\n    tcp-check send PING\n"));
    assert_eq!(connect(" linger"), connect(""));
    let proto = fail(&tcp_app("    option tcp-check\n    tcp-check connect proto h2\n"));
    assert!(proto.iter().any(|d| d.message.contains("is not supported in tcp-check connect")), "{proto:#?}");
}

#[test]
fn proto_h2_on_an_http_connect_is_the_link_check_over_h2() {
    let h = http_health(
        "    http-check connect\n\
         \x20   http-check send meth GET uri /a\n\
         \x20   http-check expect status 200\n\
         \x20   http-check connect proto h2\n\
         \x20   http-check send uri /b\n\
         \x20   http-check expect status 204\n",
    );
    assert!(h.then[0].probe.h2);
    assert!(!h.h2);
}

#[test]
fn a_connect_port_that_is_no_port_and_no_expression_is_an_error() {
    for port in ["%[var(check.p)]", "http", "0", "65536"] {
        let src = tcp_app(&format!("    option tcp-check\n    tcp-check connect port {port}\n"));
        let d = fail(&src);
        assert!(has_error(&d, line_of(&src, "    tcp-check connect"), "'port'"), "{port}: {d:#?}");
    }
}

#[test]
fn connect_alpn_without_ssl_is_an_error() {
    let src = http_app("    http-check send meth GET uri /a\n    http-check expect status 200\n    http-check connect alpn h2\n    http-check send uri /b\n    http-check expect status 204\n");
    let d = fail(&src);
    assert!(d.iter().any(|x| x.severity == Severity::Error && x.message.contains("needs 'ssl'")), "{d:#?}");
}

#[test]
fn a_connect_key_that_the_server_sets_too_is_an_error_at_the_connect() {
    // The server's own `check port` is kept with the server and wins over the route's keys, so
    // the connect's port would be ignored for that server. HAProxy lets the connect win; here it
    // is refused.
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   option httpchk GET /up\n\
               \x20   http-check connect port 8443\n\
               \x20   http-check send meth GET uri /b\n\
               \x20   http-check expect status 200\n\
               \x20   server s1 10.0.0.1:8080 check port 8080\n";
    let d = fail(src);
    assert!(has_error(&d, line_of(src, "    http-check connect"), "заданы оба"), "{d:#?}");
}

#[test]
fn a_comment_of_a_send_changes_nothing_else() {
    let mut with = tcp_health("    option tcp-check\n    tcp-check send PING comment hello\n    tcp-check send-binary 0d0a comment bye\n    tcp-check expect string +PONG\n");
    let without = tcp_health("    option tcp-check\n    tcp-check send PING\n    tcp-check send-binary 0d0a\n    tcp-check expect string +PONG\n");
    with.tcp_steps.retain(|s| !matches!(s, TcpStep::Comment(_)));
    assert_eq!(with.tcp_steps, without.tcp_steps);
    let with = http_health("    option httpchk\n    http-check send meth GET uri /up comment hello\n");
    let without = http_health("    option httpchk\n    http-check send meth GET uri /up\n");
    assert_eq!(HealthCheck { send_comment: None, ..with }, without);
}

/// configuration.txt, `tcp-check connect port <expr>`: a number or a sample expression.
#[test]
fn the_port_of_a_connect_may_be_an_expression_and_that_of_its_address_counts() {
    let h = tcp_health("    option tcp-check\n    tcp-check set-var(check.port) int(1234)\n    tcp-check connect port var(check.port)\n    tcp-check connect addr 10.9.9.9:81\n    tcp-check connect addr 10.9.9.9:81 port 82 ssl alpn imap,pop3 proto none\n");
    assert_eq!((h.port, h.port_expr.as_deref()), (None, Some("var(check.port)")));
    let at: Vec<_> = h.then.iter().map(|l| (l.connect.addr.map(|a| a.to_string()), l.connect.port)).collect();
    assert_eq!(at, [(Some("10.9.9.9".into()), Some(81)), (Some("10.9.9.9".into()), Some(82))]);
    assert_eq!(h.then[1].connect.alpn.as_deref(), Some("imap,pop3"));
}

/// The comment of what is sent, its own or the one before it, comes with it.
#[test]
fn a_send_has_its_comment() {
    let h = tcp_health("    option tcp-check\n    tcp-check connect\n    tcp-check send PING comment ping\n    tcp-check expect string PONG\n    tcp-check comment bye\n    tcp-check send-binary 0a\n");
    let steps = &h.tcp_steps;
    assert_eq!(steps[..2], [TcpStep::Comment("ping".into()), TcpStep::Send(b"PING".to_vec())]);
    assert_eq!(steps[3..], [TcpStep::Comment("bye".into()), TcpStep::Send(vec![10])]);
    let h = http_health("    http-check connect\n    http-check send uri /a comment first\n    http-check expect status 200\n    http-check connect\n    http-check comment second\n    http-check send uri /b\n");
    assert_eq!(h.send_comment.as_deref(), Some("first"));
    assert_eq!(h.then[0].probe.send_comment.as_deref(), Some("second"));
}
