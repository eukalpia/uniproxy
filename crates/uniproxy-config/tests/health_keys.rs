//! Health-check keys: timing, init-state, expect rules, check kinds, tcp steps, agent.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ExpectOpts, ObserveMode, Pattern, PatternHow};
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
    Ok(c.tcp[0].pool.health.clone())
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
            HttpRule { negate: false, test: HttpTest::Status(vec![(200, 299), (301, 301)]), comment: None, opts: ExpectOpts::default() },
            HttpRule { negate: true, test: HttpTest::String(b"down".to_vec()), comment: None, opts: ExpectOpts::default() },
            HttpRule { negate: false, test: HttpTest::Header { name: Pattern::is("x-up"), value: Some(Pattern::is("yes")), whole: false }, comment: None, opts: ExpectOpts::default() },
            HttpRule { negate: false, test: HttpTest::RString("^ok".into()), comment: None, opts: ExpectOpts::default() },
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
            TcpStep::Expect(TcpExpect::String(b"+PONG".to_vec()), None, ExpectOpts::default()),
            TcpStep::Expect(TcpExpect::RString("^ok".into()), None, ExpectOpts::default()),
            TcpStep::Expect(TcpExpect::Binary(vec![0x0a, 0x0b]), None, ExpectOpts::default()),
        ]
    );
}

#[test]
fn tcp_expect_forms_rbinary_and_the_log_format_ones_decode() {
    let h = listener_health("{tcp: [{expect: {rbinary: \"^0001\"}}, {expect: {\"!string-lf\": \"%[str(x)]\"}}, {expect: {binary-lf: \"%[str(0a)]\"}}]}").unwrap();
    assert_eq!(
        h.tcp_steps,
        vec![
            TcpStep::Expect(TcpExpect::RBinary("^0001".into()), None, ExpectOpts::default()),
            TcpStep::Expect(TcpExpect::Not(Box::new(TcpExpect::StringLf("%[str(x)]".into()))), None, ExpectOpts::default()),
            TcpStep::Expect(TcpExpect::BinaryLf("%[str(0a)]".into()), None, ExpectOpts::default()),
        ]
    );
    assert!(listener_health("{tcp: [{expect: {rbinary: \"(\"}}]}").is_err());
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
    assert_eq!(h.agent, Some(AgentCheck { addr: None, port: 9000, inter: Duration::from_secs(2), send: None }));
    let h = route_health("{agent: {port: 9001, inter: 1s, send: \"hi\\\\n\"}}").unwrap();
    assert_eq!(h.agent, Some(AgentCheck { addr: None, port: 9001, inter: Duration::from_secs(1), send: Some(b"hi\n".to_vec()) }));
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

#[test]
fn a_rule_says_when_it_is_judged_and_what_drains_the_server() {
    let h = route_health("{path: /h, expect: [{status: \"200\", min_recv: 4, on_match: drain}, {string: ok, on_mismatch: drain}]}").unwrap();
    assert_eq!(h.expect[0].opts, ExpectOpts { min_recv: Some(4), drain_on_match: true, drain_on_mismatch: false });
    assert_eq!(h.expect[1].opts, ExpectOpts { min_recv: None, drain_on_match: false, drain_on_mismatch: true });
}

#[test]
fn a_rule_can_only_drain_and_wait_for_what_is_read() {
    let e = route_health("{path: /h, expect: [{status: \"200\", on_match: pass}]}").unwrap_err();
    assert!(e.contains("on_match: допустимо только drain"), "{e}");
    let e = route_health("{path: /h, expect: [{string: ok, min_recv: 16385}]}").unwrap_err();
    assert!(e.contains("min_recv не больше 16384"), "{e}");
}

#[test]
fn a_tcp_expect_takes_the_options_and_can_be_turned_around() {
    let h = route_health("{tcp: [{expect: {string: \"+PONG\", min_recv: 7, on_mismatch: drain}}, {expect: {\"!rstring\": \"^-ERR\"}}]}").unwrap();
    let TcpStep::Expect(_, _, opts) = &h.tcp_steps[0] else { panic!("{:?}", h.tcp_steps) };
    assert_eq!(*opts, ExpectOpts { min_recv: Some(7), drain_on_match: false, drain_on_mismatch: true });
    let not = TcpExpect::Not(Box::new(TcpExpect::RString("^-ERR".into())));
    assert_eq!(h.tcp_steps[1], TcpStep::Expect(not, None, ExpectOpts::default()));
}

#[test]
fn a_header_rule_compares_in_the_way_its_key_says() {
    let h = route_health("{path: /h, expect: [{header: {name_beg: x-, value_reg: \"^up$\", whole: true}}]}").unwrap();
    let (name, value) = (Pattern { how: PatternHow::Begins, text: "x-".into() }, Pattern { how: PatternHow::Regex, text: "^up$".into() });
    assert_eq!(h.expect[0].test, HttpTest::Header { name, value: Some(value), whole: true });
}

/// Nothing in the configuration can put a line of its own into the request.
#[test]
fn the_parts_of_a_request_have_no_spaces_and_control_characters() {
    for (keys, why) in [
        ("path: \"/a b\"", "%20"),
        ("path: \"/a\\r\\nX: y\"", "управляющих"),
        ("path: /up, host: \"a\\nX: y\"", "в host"),
        ("path: /up, headers: {x-a: \"b\\nc: d\"}", "в значении заголовка"),
        ("path: /up, headers: {\"x a\": b}", "имя заголовка"),
        ("path: \"*\"", "method: OPTIONS"),
    ] {
        let e = route_health(&format!("{{{keys}}}")).unwrap_err();
        assert!(e.contains(why), "{keys}: {e}");
    }
    assert_eq!(route_health("{path: \"*\", method: OPTIONS}").unwrap().path.as_deref(), Some("*"));
    assert_eq!(route_health("{path: /up, headers: {x_a: b}}").unwrap().headers, [("x_a".to_string(), "b".to_string())]);
}

#[test]
fn only_servers_of_routes_can_be_observed_by_their_responses() {
    let of = |place: &str, name: &str| {
        from_yaml(&format!("{place}\n    {name}: [{{addr: \"127.0.0.1:81\", check: {{observe: layer7}}}}]\n"), "t.yaml").map_err(|e| format!("{e:?}"))
    };
    let c = of("sites:\n  a.test:", "to").unwrap();
    let Action::Proxy(p) = &c.sites[0].routes[0].action else { panic!() };
    assert_eq!(p.backends[0].check.as_ref().unwrap().observe, Some(Some(ObserveMode::Layer7)));
    let e = of("tcp:\n  - listen: \":5432\"", "to").unwrap_err();
    assert!(e.contains("только layer4"), "{e}");
}

#[test]
fn a_header_rule_needs_one_name_and_a_regex_that_compiles() {
    for (rule, why) in [
        ("{value: up}", "нужно имя"),
        ("{name: a, name_beg: b}", "только один вид сравнения"),
        ("{name: a, value: b, value_sub: c}", "только один вид сравнения"),
        ("{name: a, value_reg: \"(\"}", "regex"),
        ("{name: \"\"}", "не может быть пустым"),
    ] {
        let e = route_health(&format!("{{path: /h, expect: [{{header: {rule}}}]}}")).unwrap_err();
        assert!(e.contains(why), "{rule}: {e}");
    }
}

#[test]
fn send_state_is_a_flag_of_an_http_check() {
    assert!(route_health("{path: /h, send_state: true}").unwrap().send_state);
    assert!(!route_health("{path: /h}").unwrap().send_state);
}

#[test]
fn grpc_kind_takes_its_service_name() {
    let h = route_health("{type: grpc, service: api.v1}").unwrap();
    assert_eq!(h.kind, CheckKind::Grpc { service: "api.v1".into() });
    assert_eq!(route_health("{type: grpc}").unwrap().kind, CheckKind::Grpc { service: String::new() });
}

#[test]
fn grpc_service_longer_than_127_bytes_is_an_error() {
    let long = "a".repeat(128);
    assert!(route_health(&format!("{{type: grpc, service: {long}}}")).is_err());
}

#[test]
fn service_is_only_for_grpc_and_h2_only_for_http_or_grpc() {
    assert!(route_health("{type: tcp, service: x}").is_err());
    assert!(route_health("{type: redis, h2: true}").is_err());
    assert!(route_health("{path: /h, h2: true}").unwrap().h2);
}
