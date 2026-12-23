//! Health-check keys: timing, init-state, expect rules, check kinds, tcp steps, agent.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{
    Action, AgentCheck, CheckKind, Config, HealthCheck, HttpRule, HttpTest, InitState, MysqlMode, Proxy, TcpExpect, TcpStep,
};

fn route_health(health: &str) -> Result<HealthCheck, String> {
    let src = format!("sites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n    health: {health}\n");
    let c: Config = from_yaml(&src, "t.yaml").map_err(|e| format!("{e:?}"))?;
    let Action::Proxy(Proxy { health, .. }) = &c.sites[0].routes[0].action else { panic!("not a proxy") };
    Ok(health.clone())
}

fn listener_health(health: &str) -> Result<HealthCheck, String> {
    let src = format!("tcp:\n  - listen: \":5432\"\n    to: [\"10.0.0.1:5432\"]\n    health: {health}\n");
    let c = from_yaml(&src, "t.yaml").map_err(|e| format!("{e:?}"))?;
    Ok(c.tcp[0].health.clone())
}

#[test]
fn timing_keys_are_decoded() {
    let h = route_health("{every: 5s, fastinter: 500ms, downinter: 10s, init_state: down, log_checks: true}").unwrap();
    assert_eq!(h.every, Duration::from_secs(5));
    assert_eq!(h.fastinter, Some(Duration::from_millis(500)));
    assert_eq!(h.downinter, Some(Duration::from_secs(10)));
    assert_eq!(h.init_state, InitState::Down);
    assert!(h.log_checks);
}

#[test]
fn timing_defaults_are_unset_and_fully_up() {
    let h = route_health("{every: 5s}").unwrap();
    assert_eq!(h.fastinter, None);
    assert_eq!(h.downinter, None);
    assert_eq!(h.init_state, InitState::FullyUp);
    assert!(!h.log_checks);
    assert_eq!(h.kind, CheckKind::Http);
}

#[test]
fn init_state_accepts_the_four_haproxy_values_only() {
    for (text, want) in [("up", InitState::Up), ("down", InitState::Down), ("fully-up", InitState::FullyUp), ("fully-down", InitState::FullyDown)] {
        assert_eq!(route_health(&format!("{{init_state: {text}}}")).unwrap().init_state, want);
    }
    assert!(route_health("{init_state: sideways}").is_err());
}

#[test]
fn expect_rules_map_status_string_header_and_negation() {
    let h = route_health(
        "{path: /h, expect: [{status: \"200-299, 301\"}, {\"!string\": \"down\"}, {header: {name: x-up, value: \"yes\"}}, {rstring: \"^ok\"}]}",
    )
    .unwrap();
    assert_eq!(
        h.expect,
        vec![
            HttpRule { negate: false, test: HttpTest::Status(vec![(200, 299), (301, 301)]), comment: None },
            HttpRule { negate: true, test: HttpTest::String(b"down".to_vec()), comment: None },
            HttpRule { negate: false, test: HttpTest::Header { name: "x-up".into(), value: Some("yes".into()) }, comment: None },
            HttpRule { negate: false, test: HttpTest::RString("^ok".into()), comment: None },
        ]
    );
}

#[test]
fn expect_rejects_bad_status_regex_and_unknown_rules() {
    assert!(route_health("{expect: [{status: \"999-100\"}]}").is_err());
    assert!(route_health("{expect: [{rstring: \"(\"}]}").is_err());
    assert!(route_health("{expect: [{sometimes: x}]}").is_err());
    assert!(route_health("{expect: [{status: \"200\", string: x}]}").is_err());
}

#[test]
fn disable_on_404_is_decoded() {
    assert!(route_health("{disable_on_404: true}").unwrap().disable_on_404);
}

#[test]
fn kinds_redis_smtp_tcp_and_http_on_routes() {
    assert_eq!(route_health("{type: redis}").unwrap().kind, CheckKind::Redis);
    assert_eq!(route_health("{type: smtp}").unwrap().kind, CheckKind::Smtp);
    assert_eq!(route_health("{type: tcp}").unwrap().kind, CheckKind::Tcp);
    assert_eq!(listener_health("{type: redis}").unwrap().kind, CheckKind::Redis);
}

#[test]
fn unknown_kinds_are_errors_with_a_reason() {
    let e = route_health("{type: nonsense}").unwrap_err();
    assert!(e.contains("проверки") || e.contains("вид"), "{e}");
}

#[test]
fn wire_kinds_take_their_user_and_mode() {
    let mysql = |user: Option<&str>, mode| CheckKind::Mysql { user: user.map(str::to_string), mode };
    assert_eq!(route_health("{type: mysql}").unwrap().kind, mysql(None, MysqlMode::Post41));
    assert_eq!(route_health("{type: mysql, user: haproxy}").unwrap().kind, mysql(Some("haproxy"), MysqlMode::Post41));
    assert_eq!(route_health("{type: mysql, user: haproxy, mysql: pre41}").unwrap().kind, mysql(Some("haproxy"), MysqlMode::Pre41));
    assert_eq!(route_health("{type: pgsql, user: haproxy}").unwrap().kind, CheckKind::Pgsql { user: "haproxy".into() });
    assert_eq!(route_health("{type: ldap}").unwrap().kind, CheckKind::Ldap);
    assert_eq!(route_health("{type: ssl_hello}").unwrap().kind, CheckKind::SslHello);
    assert_eq!(listener_health("{type: mysql, user: haproxy, mysql: post41}").unwrap().kind, mysql(Some("haproxy"), MysqlMode::Post41));
    assert_eq!(listener_health("{type: pgsql, user: haproxy}").unwrap().kind, CheckKind::Pgsql { user: "haproxy".into() });
}

#[test]
fn wire_keys_need_their_kind_and_a_user_that_fits() {
    let cases = [
        ("{type: pgsql}", "требует user"),
        ("{type: pgsql, user: \"\"}", "user пустой"),
        ("{type: pgsql, user: \"a\\0b\"}", "NUL"),
        ("{type: mysql, user: \"\"}", "user пустой"),
        ("{type: mysql, mysql: pre41}", "вместе с user"),
        ("{type: mysql, user: haproxy, mysql: post80}", "режим"),
        ("{type: ldap, user: haproxy}", "только для видов mysql и pgsql"),
        ("{type: redis, user: haproxy}", "только для видов mysql и pgsql"),
        ("{user: haproxy}", "только для видов mysql и pgsql"),
        ("{type: ssl_hello, mysql: post41}", "только для вида mysql"),
    ];
    for (health, want) in cases {
        let e = route_health(health).unwrap_err();
        assert!(e.contains(want), "{health}: {e}");
    }
}

#[test]
fn tcp_sequence_steps_decode_send_and_expect() {
    let h = listener_health(
        "{tcp: [{send: \"PING\\\\r\\\\n\"}, {send_binary: \"00ff\"}, {expect: {string: \"+PONG\"}}, {expect: {rstring: \"^ok\"}}, {expect: {binary: \"0a0b\"}}]}",
    )
    .unwrap();
    assert_eq!(
        h.tcp_steps,
        vec![
            TcpStep::Send(b"PING\r\n".to_vec()),
            TcpStep::Send(vec![0x00, 0xff]),
            TcpStep::Expect(TcpExpect::String(b"+PONG".to_vec()), None),
            TcpStep::Expect(TcpExpect::RString("^ok".into()), None),
            TcpStep::Expect(TcpExpect::Binary(vec![0x0a, 0x0b]), None),
        ]
    );
}

#[test]
fn tcp_sequence_rejects_connect_and_bad_steps() {
    assert!(listener_health("{tcp: [{connect: {port: 1}}]}").is_err());
    assert!(listener_health("{tcp: [{send: \"\\\\q\"}]}").is_err());
    assert!(listener_health("{tcp: [{expect: {rstring: \"(\"}}]}").is_err());
    assert!(listener_health("{tcp: []}").is_err());
}

#[test]
fn agent_block_defaults_inter_to_two_seconds() {
    let h = route_health("{agent: {port: 9000}}").unwrap();
    assert_eq!(h.agent, Some(AgentCheck { port: 9000, inter: Duration::from_secs(2), send: None }));
    let h = route_health("{agent: {port: 9001, inter: 1s, send: \"hi\\\\n\"}}").unwrap();
    assert_eq!(h.agent, Some(AgentCheck { port: 9001, inter: Duration::from_secs(1), send: Some(b"hi\n".to_vec()) }));
    assert!(route_health("{agent: {inter: 1s}}").is_err(), "port is required");
    assert!(route_health("{agent: {port: 9000, inter: 0s}}").is_err());
}

/// What only one kind of check has makes it that kind, on a listener as on a route.
#[test]
fn the_keys_say_the_kind_when_type_does_not() {
    assert_eq!(listener_health("{every: 1s}").unwrap().kind, CheckKind::Tcp);
    assert_eq!(listener_health("{type: http}").unwrap().kind, CheckKind::Http);
    let h = listener_health("{path: /primary, method: OPTIONS, expect: [{status: \"200\"}]}").unwrap();
    assert_eq!((h.kind, h.path.as_deref(), &*h.method, h.expect.len()), (CheckKind::Http, Some("/primary"), "OPTIONS", 1));
    assert_eq!(route_health("{tcp: [{send: a}]}").unwrap().kind, CheckKind::Tcp);
}

#[test]
fn a_key_of_another_kind_is_an_error() {
    for (keys, wrong) in [("type: redis, path: /up", "path"), ("type: tcp, headers: {a: b}", "headers"), ("type: http, tcp: [{send: a}]", "tcp"), ("path: /up, tcp: [{send: a}]", "path")] {
        for e in [route_health(&format!("{{{keys}}}")), listener_health(&format!("{{{keys}}}"))] {
            let e = e.unwrap_err();
            assert!(e.contains(&format!("{wrong} задаётся только для вида")), "{keys}: {e}");
        }
    }
}
