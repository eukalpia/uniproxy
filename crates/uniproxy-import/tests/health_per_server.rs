//! The values of a check that a server has of its own (observe, error-limit, on-error,
//! init-state, the agent): the route takes the value most servers have, a server with another
//! value keeps it.

use crate::common::*;
use std::time::Duration;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

fn app(servers: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {servers}"
    )
}

#[test]
fn a_server_with_its_own_observe_and_agent_keeps_them() {
    let src = app(
        "    server s1 10.0.0.1:8080 check observe layer4 error-limit 3 on-error mark-down agent-check agent-port 9001 agent-addr 10.9.9.9\n\
         \x20   server s2 10.0.0.2:8080 check\n\
         \x20   server s3 10.0.0.3:8080 check\n",
    );
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.health.observe, None, "the route keeps the value the most servers have");
    let own = p.backends[0].check.clone().expect("s1 differs");
    assert_eq!(own.observe, Some(Some(ObserveMode::Layer4)));
    assert_eq!(own.error_limit, Some(3));
    assert_eq!(own.on_error, Some(OnError::MarkDown));
    let agent = own.agent.expect("s1 has an agent").expect("with a check of its own");
    assert_eq!((agent.port, agent.addr), (9001, Some("10.9.9.9".parse().unwrap())));
    assert!(p.backends[1].check.is_none() && p.backends[2].check.is_none());
}

#[test]
fn the_most_common_value_goes_to_the_route() {
    let src = app(
        "    server s1 10.0.0.1:8080 check error-limit 5\n\
         \x20   server s2 10.0.0.2:8080 check error-limit 5\n\
         \x20   server s3 10.0.0.3:8080 check error-limit 7\n",
    );
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.health.error_limit, 5);
    assert_eq!(p.backends[2].check.as_ref().unwrap().error_limit, Some(7));
    assert!(p.backends[0].check.is_none());
}

#[test]
fn a_server_without_the_route_agent_says_no_agent_check() {
    let src = app(
        "    server s1 10.0.0.1:8080 check agent-check agent-port 9999\n\
         \x20   server s2 10.0.0.2:8080 check agent-check agent-port 9999\n\
         \x20   server s3 10.0.0.3:8080 check no-agent-check\n",
    );
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.health.agent.as_ref().map(|a| a.port), Some(9999));
    assert_eq!(p.backends[2].check.as_ref().unwrap().agent, Some(None));
}

#[test]
fn init_state_of_one_server_is_its_own() {
    let src = app(
        "    server s1 10.0.0.1:8080 check init-state down\n\
         \x20   server s2 10.0.0.2:8080 check\n\
         \x20   server s3 10.0.0.3:8080 check\n",
    );
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.backends[0].check.as_ref().unwrap().init_state, Some(InitState::Down));
    assert_eq!(p.health.init_state, InitState::FullyUp);
}

#[test]
fn a_layer7_server_among_layer4_ones_keeps_its_mode() {
    let src = app(
        "    server s1 10.0.0.1:8080 check observe layer4\n\
         \x20   server s2 10.0.0.2:8080 check observe layer4\n\
         \x20   server s3 10.0.0.3:8080 check observe layer7\n",
    );
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.health.observe, Some(ObserveMode::Layer4));
    assert_eq!(p.backends[2].check.as_ref().unwrap().observe, Some(Some(ObserveMode::Layer7)));
}

#[test]
fn layer7_in_tcp_mode_is_an_error_at_its_line() {
    let d = fail("listen db\n    bind :5432\n    mode tcp\n    server s1 10.0.0.1:5432 check observe layer7\n");
    assert!(has_error(&d, 4, "observe layer7"), "{d:#?}");
}

#[test]
fn agent_check_at_a_server_without_check_is_a_warning() {
    let (_, d) = ok(&app("    server s1 10.0.0.1:8080 check\n    server s2 10.0.0.2:8080 agent-check agent-port 9\n"));
    assert!(d.iter().any(|x| x.severity == Severity::Warning && x.message.contains("agent-check")), "{d:#?}");
}

#[test]
fn an_agent_of_a_server_keeps_its_interval() {
    let src = app(
        "    server s1 10.0.0.1:8080 check agent-check agent-port 9001 agent-inter 4s\n\
         \x20   server s2 10.0.0.2:8080 check\n",
    );
    let (cfg, _) = ok(&src);
    // Two servers, one agent with an interval: the route takes it, as the first server's.
    let a = only_proxy(&cfg, "a.example.com").health.agent.expect("the route has the agent");
    assert_eq!(a.inter, Duration::from_secs(4));
}
