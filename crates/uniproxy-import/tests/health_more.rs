//! Health checks beyond the base check: server parameters shared by a backend, the agent,
//! observe, http-check, tcp-check, redis-check, smtpchk and log-health-checks.
//! `http-check send|expect|disable-on-404`, `tcp-check`, `redis-check`, `smtpchk`, `log-health-checks`.

use crate::common;
use common::*;
use std::time::Duration;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

fn app(backend: &str, servers: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend}{servers}"
    )
}

const CHECKED: &str = "    server s1 10.0.0.1:8080 check\n    server s2 10.0.0.2:8080 check\n";

fn health(src: &str) -> HealthCheck {
    let (cfg, _) = ok(src);
    only_proxy(&cfg, "a.example.com").health
}

#[test]
fn interval_and_state_parameters_are_uniform_and_carried() {
    let servers = "    server s1 10.0.0.1:8080 check fastinter 500ms downinter 2s init-state down check-sni api.internal\n\
                   \x20   server s2 10.0.0.2:8080 check fastinter 500ms downinter 2s init-state down check-sni api.internal\n";
    let h = health(&app("", servers));
    assert_eq!(h.fastinter, Some(Duration::from_millis(500)));
    assert_eq!(h.downinter, Some(Duration::from_secs(2)));
    assert_eq!(h.init_state, InitState::Down);
    assert_eq!(h.sni.as_deref(), Some("api.internal"));
}

/// HAProxy has these options at the server: the route gets what all have in common, a server the
/// rest.
#[test]
fn what_is_different_stays_with_the_server() {
    let servers = "    server s1 10.0.0.1:8080 check port 8008 inter 1s fastinter 500ms rise 3\n\
                   \x20   server s2 10.0.0.2:8080 check port 8008 inter 1s\n\
                   \x20   server s3 10.0.0.3:8080 check port 8008 inter 4s fall 7 check-ssl\n\
                   \x20   server s4 10.0.0.4:8080 backup\n";
    let (cfg, _) = ok(&app("", servers));
    let p = only_proxy(&cfg, "a.example.com");
    let (ms, h) = (|n| Some(Duration::from_millis(n)), &p.health);
    assert_eq!((h.port, Some(h.every), Some(h.timeout), h.fastinter, h.rise, h.fall, h.tls), (Some(8008), ms(1000), ms(1000), None, 3, 3, None));
    let own = |c| Some(ServerCheck { ..c });
    let none = ServerCheck::default;
    assert_eq!(p.backends[0].check, own(ServerCheck { fastinter: ms(500), ..none() }));
    assert_eq!(p.backends[1].check, own(ServerCheck { rise: Some(2), ..none() }));
    assert_eq!(p.backends[2].check, own(ServerCheck { every: ms(4000), timeout: ms(4000), rise: Some(2), fall: Some(7), tls: Some(true), ..none() }));
    assert_eq!(p.backends[3].check, own(ServerCheck { off: true, ..none() }));
}

#[test]
fn options_of_a_check_that_is_not_there_are_a_warning() {
    let (cfg, d) = ok(&app("", "    server s1 10.0.0.1:8080 port 8008 check-ssl\n"));
    assert!(!only_proxy(&cfg, "a.example.com").health.enabled);
    assert!(d.iter().any(|d| d.severity == Severity::Warning && d.message.contains("port, check-ssl не действует без check")), "{d:#?}");
}

#[test]
fn agent_check_maps_port_interval_and_send() {
    let servers = "    server s1 10.0.0.1:8080 check agent-check agent-port 9999 agent-inter 3s agent-send up\\n\n\
                   \x20   server s2 10.0.0.2:8080 check agent-check agent-port 9999 agent-inter 3s agent-send up\\n\n";
    let h = health(&app("", servers));
    let a = h.agent.expect("agent");
    assert_eq!(a.port, 9999);
    assert_eq!(a.inter, Duration::from_secs(3));
    assert_eq!(a.send.as_deref(), Some(&b"up\n"[..]));
}

#[test]
fn agent_check_without_port_is_error() {
    let d = fail(&app("", "    server s1 10.0.0.1:8080 check agent-check\n"));
    assert!(has_error(&d, 8, "agent-port"), "{d:#?}");
}

#[test]
fn observe_error_limit_and_on_error_map() {
    let servers = "    server s1 10.0.0.1:8080 check observe layer7 error-limit 5 on-error mark-down\n\
                   \x20   server s2 10.0.0.2:8080 check observe layer7 error-limit 5 on-error mark-down\n";
    let h = health(&app("", servers));
    assert_eq!(h.observe, Some(ObserveMode::Layer7));
    assert_eq!(h.error_limit, 5);
    assert_eq!(h.on_error, OnError::MarkDown);
}

#[test]
fn observe_without_any_check_is_error() {
    let d = fail(&app("", "    server s1 10.0.0.1:8080 observe layer4\n"));
    assert!(has_error(&d, 8, "observe"), "{d:#?}");
}

#[test]
fn fastinter_without_check_is_warning_only() {
    let (_, diags) = ok(&app("", "    server s1 10.0.0.1:8080 fastinter 1s\n"));
    assert!(diags.iter().any(|d| d.severity == Severity::Warning && d.line == 8), "{diags:#?}");
}

#[test]
fn http_check_expect_status_string_and_negation_map() {
    let backend = "    option httpchk GET /up\n\
                   \x20   http-check expect status 200,201,300-310\n\
                   \x20   http-check expect ! string maintenance\n\
                   \x20   http-check expect rstring ^ok\n\
                   \x20   http-check expect hdr name x-up value yes\n";
    let h = health(&app(backend, CHECKED));
    assert_eq!(h.expect.len(), 4);
    assert_eq!(h.expect[0].test, HttpTest::Status(vec![(200, 200), (201, 201), (300, 310)]));
    assert!(h.expect[1].negate);
    assert_eq!(h.expect[1].test, HttpTest::String(b"maintenance".to_vec()));
    assert_eq!(h.expect[2].test, HttpTest::RString("^ok".into()));
    assert_eq!(h.expect[3].test, HttpTest::Header { name: Pattern::is("x-up"), value: Some(Pattern::is("yes")), whole: false });
}

#[test]
fn http_check_send_maps_method_uri_host_and_headers() {
    let backend = "    http-check send meth HEAD uri /health hdr Host api.internal hdr X-Probe yes\n";
    let h = health(&app(backend, CHECKED));
    assert_eq!(h.method, "HEAD");
    assert_eq!(h.path.as_deref(), Some("/health"));
    assert_eq!(h.host.as_deref(), Some("api.internal"));
    assert_eq!(h.headers, [("X-Probe".to_string(), "yes".to_string())]);
}

#[test]
fn disable_on_404_and_log_health_checks_map() {
    let backend = "    option log-health-checks\n    option httpchk\n    http-check disable-on-404\n";
    let h = health(&app(backend, CHECKED));
    assert!(h.log_checks && h.disable_on_404);
}

#[test]
fn http_check_rules_without_httpchk_are_a_warning() {
    let (cfg, d) = ok(&app("    http-check disable-on-404\n", CHECKED));
    assert!(!only_proxy(&cfg, "a.example.com").health.disable_on_404);
    assert!(d.iter().any(|d| d.line == 8 && d.message.contains("http-check без option httpchk")), "{d:#?}");
}

#[test]
fn redis_check_maps_to_redis_kind() {
    let h = health(&app("    option redis-check\n", CHECKED));
    assert_eq!(h.kind, CheckKind::Redis);
}

#[test]
fn smtpchk_maps_to_smtp_kind_with_default_hello() {
    let h = health(&app("    option smtpchk\n", CHECKED));
    assert_eq!(h.kind, CheckKind::Smtp);
}

#[test]
fn smtpchk_with_other_hello_is_error() {
    let d = fail(&app("    option smtpchk EHLO mail.example.com\n", CHECKED));
    assert!(has_error(&d, 8, "smtpchk"), "{d:#?}");
}

#[test]
fn tcp_check_steps_map_to_health_tcp() {
    let src = "frontend mail\n\
               \x20   bind :2525\n\
               \x20   mode tcp\n\
               \x20   default_backend mx\n\
               backend mx\n\
               \x20   mode tcp\n\
               \x20   option tcp-check\n\
               \x20   tcp-check connect\n\
               \x20   tcp-check send \"EHLO test\\r\\n\"\n\
               \x20   tcp-check expect rstring ^250\n\
               \x20   tcp-check send-binary 0a0d\n\
               \x20   tcp-check expect binary 4f4b\n\
               \x20   server m1 10.0.0.5:25 check\n";
    let (cfg, _) = ok(src);
    let steps = &cfg.tcp[0].pool.health.tcp_steps;
    assert_eq!(steps.len(), 4);
    assert_eq!(steps[0], TcpStep::Send(b"EHLO test\r\n".to_vec()));
    assert_eq!(steps[1], TcpStep::Expect(TcpExpect::RString("^250".into()), None, ExpectOpts::default()));
    assert_eq!(steps[2], TcpStep::Send(vec![0x0a, 0x0d]));
    assert_eq!(steps[3], TcpStep::Expect(TcpExpect::Binary(b"OK".to_vec()), None, ExpectOpts::default()));
}

#[test]
fn tcp_check_steps_without_option_are_dropped_with_warning() {
    let src = "frontend mail\n\
               \x20   bind :2525\n\
               \x20   mode tcp\n\
               \x20   default_backend mx\n\
               backend mx\n\
               \x20   mode tcp\n\
               \x20   tcp-check send PING\n\
               \x20   server m1 10.0.0.5:25 check\n";
    let (cfg, diags) = ok(src);
    assert!(cfg.tcp[0].pool.health.tcp_steps.is_empty());
    assert!(diags.iter().any(|d| d.line == 7 && d.message.contains("option tcp-check")), "{diags:#?}");
}

/// The usual configuration for PostgreSQL with Patroni.
#[test]
fn a_tcp_backend_may_be_checked_over_http() {
    let src = "listen postgres\n\
               \x20   bind :5000\n\
               \x20   mode tcp\n\
               \x20   option httpchk OPTIONS /primary\n\
               \x20   http-check expect status 200\n\
               \x20   default-server inter 3s fall 3 rise 2 on-marked-down shutdown-sessions\n\
               \x20   server pg1 10.0.0.1:5432 maxconn 100 check port 8008\n\
               \x20   server pg2 10.0.0.2:5432 maxconn 100 check port 8008\n";
    let (cfg, _) = ok(src);
    let l = &cfg.tcp[0];
    let h = &l.pool.health;
    assert_eq!((&h.kind, &*h.method, h.path.as_deref(), h.port, h.expect.len()), (&CheckKind::Http, "OPTIONS", Some("/primary"), Some(8008), 1));
    assert_eq!((h.every, h.fall, h.rise), (Duration::from_secs(3), 3, 2));
    assert!(l.pool.backends.iter().all(|b| b.shutdown_when_down && b.check.is_none() && b.max_connections == Some(100)));
}

/// `http-check comment` is for the expect after it: its text is the reason of that rule's failure.
#[test]
fn http_check_comment_goes_to_the_next_expect_rule() {
    let backend = "    option httpchk GET /ready\n\
                   \x20   http-check comment ready-wait\n\
                   \x20   http-check expect status 200\n\
                   \x20   http-check expect ! string down comment not-down\n";
    let (cfg, diags) = ok(&app(backend, CHECKED));
    let h = only_proxy(&cfg, "a.example.com").health;
    assert_eq!(h.expect[0].comment.as_deref(), Some("ready-wait"));
    assert_eq!(h.expect[1].comment.as_deref(), Some("not-down"));
    assert!(!diags.iter().any(|d| d.message.contains("comment не переносится")), "{diags:#?}");
}

#[test]
fn http_check_comment_before_a_send_is_dropped_with_the_send() {
    let backend = "    option httpchk GET /ready\n\
                   \x20   http-check comment for-nothing\n\
                   \x20   http-check send meth HEAD\n\
                   \x20   http-check expect status 200\n";
    let h = health(&app(backend, CHECKED));
    assert_eq!(h.expect[0].comment, None);
}

/// As HAProxy has it (`check_tcpcheck_rules`): a comment is for all the rules of one kind that follow.
#[test]
fn a_tcp_check_comment_is_for_the_expects_up_to_the_next_send() {
    let src = "frontend mail\n\
               \x20   bind :2525\n\
               \x20   mode tcp\n\
               \x20   default_backend mx\n\
               backend mx\n\
               \x20   mode tcp\n\
               \x20   option tcp-check\n\
               \x20   tcp-check send PING\n\
               \x20   tcp-check comment pong-wait\n\
               \x20   tcp-check expect string +PONG\n\
               \x20   tcp-check expect string OK comment last-word\n\
               \x20   tcp-check expect string yes\n\
               \x20   tcp-check send QUIT\n\
               \x20   tcp-check expect string bye\n\
               \x20   server m1 10.0.0.5:25 check\n";
    let (cfg, diags) = ok(src);
    let comments: Vec<_> = cfg.tcp[0].pool.health.tcp_steps.iter().filter_map(|s| match s {
        TcpStep::Expect(_, comment, _) => Some(comment.as_deref()),
        TcpStep::Send(_) | TcpStep::SendFmt(_) | TcpStep::SendBinaryFmt(_) | TcpStep::Var(_) | TcpStep::Comment(_) => None,
    }).collect();
    assert_eq!(comments, [Some("pong-wait"), Some("last-word"), Some("pong-wait"), None]);
    assert!(!diags.iter().any(|d| d.message.contains("comment не переносится")), "{diags:#?}");
}

#[test]
fn a_header_of_a_check_is_sent_once_and_its_name_has_no_case() {
    let d = fail(&app("    option httpchk\n    http-check send meth GET uri / hdr X-A 1 hdr x-a 2\n", CHECKED));
    assert!(has_error(&d, 9, "дважды"), "{d:#?}");
}

/// A check that `defaults` ask for is gone, with the request that it would have sent.
#[test]
fn an_option_that_is_taken_back_leaves_no_check() {
    for (option, no) in [("option mysql-check user u", "mysql-check"), ("option smtpchk", "smtpchk"), ("option redis-check", "redis-check"), ("option ldap-check", "ldap-check")] {
        let src = format!("defaults\n    {option}\n{}", app(&format!("    no option {no}\n"), CHECKED));
        assert_eq!(health(&src).kind, CheckKind::Tcp, "{option}");
    }
    let src = format!("defaults\n    option httpchk GET /old\n{}", app("    no option httpchk\n    option tcp-check\n    tcp-check connect\n", CHECKED));
    assert_eq!(health(&src).kind, CheckKind::Tcp);
}
