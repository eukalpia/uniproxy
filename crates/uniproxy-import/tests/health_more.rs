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

#[test]
fn fastinter_differing_between_servers_is_error() {
    let servers = "    server s1 10.0.0.1:8080 check fastinter 500ms\n    server s2 10.0.0.2:8080 check fastinter 1s\n";
    let d = fail(&app("", servers));
    assert!(has_error(&d, 9, "fastinter"), "{d:#?}");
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
                   \x20   http-check expect header x-up value yes\n";
    let h = health(&app(backend, CHECKED));
    assert_eq!(h.expect.len(), 4);
    assert_eq!(h.expect[0].test, HttpTest::Status(vec![(200, 200), (201, 201), (300, 310)]));
    assert!(h.expect[1].negate);
    assert_eq!(h.expect[1].test, HttpTest::String(b"maintenance".to_vec()));
    assert_eq!(h.expect[2].test, HttpTest::RString("^ok".into()));
    assert_eq!(h.expect[3].test, HttpTest::Header { name: "x-up".into(), value: Some("yes".into()) });
}

#[test]
fn http_check_expect_min_recv_is_error() {
    let backend = "    option httpchk\n    http-check expect status 200 min-recv 10\n";
    let d = fail(&app(backend, CHECKED));
    assert!(has_error(&d, 9, "min-recv"), "{d:#?}");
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
fn http_check_send_body_is_refused() {
    let d = fail(&app("    http-check send meth POST body hello\n", CHECKED));
    assert!(has_error(&d, 8, "body"), "{d:#?}");
}

#[test]
fn disable_on_404_and_log_health_checks_map() {
    let backend = "    option log-health-checks\n    http-check disable-on-404\n";
    let h = health(&app(backend, CHECKED));
    assert!(h.log_checks && h.disable_on_404);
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
    let steps = &cfg.tcp[0].health.tcp_steps;
    assert_eq!(steps.len(), 4);
    assert_eq!(steps[0], TcpStep::Send(b"EHLO test\r\n".to_vec()));
    assert_eq!(steps[1], TcpStep::Expect(TcpExpect::RString("^250".into())));
    assert_eq!(steps[2], TcpStep::Send(vec![0x0a, 0x0d]));
    assert_eq!(steps[3], TcpStep::Expect(TcpExpect::Binary(b"OK".to_vec())));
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
    assert!(cfg.tcp[0].health.tcp_steps.is_empty());
    assert!(diags.iter().any(|d| d.line == 7 && d.message.contains("option tcp-check")), "{diags:#?}");
}

#[test]
fn tcp_check_expect_with_extra_conditions_is_error() {
    let src = "frontend mail\n\
               \x20   bind :2525\n\
               \x20   mode tcp\n\
               \x20   default_backend mx\n\
               backend mx\n\
               \x20   mode tcp\n\
               \x20   option tcp-check\n\
               \x20   tcp-check expect string 220 min-recv 3\n\
               \x20   server m1 10.0.0.5:25 check\n";
    let d = fail(src);
    assert!(has_error(&d, 8, "min-recv"), "{d:#?}");
}

#[test]
fn http_check_in_tcp_backend_is_error() {
    let src = "frontend mail\n\
               \x20   bind :2525\n\
               \x20   mode tcp\n\
               \x20   default_backend mx\n\
               backend mx\n\
               \x20   mode tcp\n\
               \x20   option httpchk GET /\n\
               \x20   server m1 10.0.0.5:25 check\n";
    let d = fail(src);
    assert!(has_error(&d, 7, "httpchk"), "{d:#?}");
}
