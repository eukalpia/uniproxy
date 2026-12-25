//! The `checks` section: named checks that routes (`health: NAME`) and servers (`check: NAME`) use,
//! and the comments of expect rules.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ExpectOpts, Action, CheckKind, Config, HealthCheck, HttpRule, HttpTest, ServerCheck, TcpExpect, TcpStep};

const CHECKS: &str = "checks:\n  web: {path: /up, every: 2s}\n  off-one: off\n";

fn site(health: &str) -> Result<HealthCheck, String> {
    let src = format!("{CHECKS}sites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n    health: {health}\n");
    let c: Config = from_yaml(&src, "t.yaml").map_err(|e| format!("{e:?}"))?;
    let Action::Proxy(p) = &c.sites[0].routes[0].action else { panic!("not a proxy") };
    Ok(p.health.clone())
}

fn server_check(check: &str) -> Result<Option<ServerCheck>, String> {
    let src = format!("{CHECKS}tcp:\n  - listen: \":5432\"\n    health: off\n    to:\n      - addr: 10.0.0.1:5432\n        check: {check}\n");
    let c = from_yaml(&src, "t.yaml").map_err(|e| format!("{e:?}"))?;
    Ok(c.tcp[0].pool.backends[0].check.clone())
}

#[test]
fn a_route_takes_the_named_check() {
    let h = site("web").unwrap();
    assert!(h.enabled);
    assert_eq!(h.path.as_deref(), Some("/up"));
    assert_eq!(h.every, Duration::from_secs(2));
    assert_eq!(h.timeout, HealthCheck::default().timeout);
}

#[test]
fn a_named_check_that_is_off_turns_the_route_off() {
    assert!(!site("off-one").unwrap().enabled);
}

#[test]
fn an_unknown_name_is_an_error_at_its_place() {
    let err = site("nope").unwrap_err();
    assert!(err.contains("nope"), "{err}");
}

#[test]
fn a_name_twice_in_checks_is_an_error() {
    // The YAML reader refuses a repeated key before the names are looked at.
    let src = "checks:\n  web: {path: /a}\n  web: {path: /b}\nsites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n";
    let err = from_yaml(src, "t.yaml").map_err(|e| format!("{e:?}")).unwrap_err();
    assert!(err.contains("дублирующийся ключ"), "{err}");
}

#[test]
fn a_named_check_cannot_name_another_one() {
    let src = "checks:\n  a: {health: web}\n  web: {path: /up}\nsites:\n  x.test:\n    to: [\"10.0.0.1:80\"]\n";
    assert!(from_yaml(src, "t.yaml").is_err());
}

#[test]
fn a_server_takes_the_named_check_as_its_base() {
    let c = server_check("web").unwrap().expect("a check");
    let base = c.base.expect("named base");
    assert_eq!(base.path.as_deref(), Some("/up"));
    assert!(!c.off);
}

#[test]
fn a_server_with_an_off_named_check_is_not_checked() {
    assert_eq!(server_check("off-one").unwrap(), Some(ServerCheck { off: true, ..ServerCheck::default() }));
}

#[test]
fn a_server_check_with_an_unknown_name_is_an_error() {
    assert!(server_check("nope").unwrap_err().contains("nope"));
}

#[test]
fn a_server_with_a_named_check_is_fine_when_the_route_has_none() {
    // The route says `health: off`; the server's own named check still checks the server.
    assert!(server_check("web").is_ok());
}

#[test]
fn expect_rules_take_a_comment() {
    let src = format!(
        "{CHECKS}sites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n    health: {{expect: [{{status: \"200\", comment: \"need 200\"}}, {{\"!string\": \"down\"}}]}}\n"
    );
    let c = from_yaml(&src, "t.yaml").unwrap();
    let Action::Proxy(p) = &c.sites[0].routes[0].action else { panic!("not a proxy") };
    assert_eq!(
        p.health.expect,
        vec![
            HttpRule { negate: false, test: HttpTest::Status(vec![(200, 200)]), comment: Some("need 200".into()), opts: ExpectOpts::default() },
            HttpRule { negate: true, test: HttpTest::String(b"down".to_vec()), comment: None, opts: ExpectOpts::default() },
        ]
    );
}

#[test]
fn a_tcp_rule_takes_a_comment_too() {
    let src = "tcp:\n  - listen: \":6379\"\n    to: [\"10.0.0.1:6379\"]\n    health:\n      tcp:\n        - send: \"PING\\\\r\\\\n\"\n        - expect: {string: \"+PONG\", comment: pong}\n";
    let steps = from_yaml(src, "t.yaml").unwrap().tcp.remove(0).pool.health.tcp_steps;
    assert_eq!(steps[1], TcpStep::Expect(TcpExpect::String(b"+PONG".to_vec()), Some("pong".into()), ExpectOpts::default()));
}

/// `GET /` is HTTP/1.1, and a server that speaks HTTP/2 need not know it: a named check is changed
/// for it as that of the route is, unless it says itself what it wants.
#[test]
fn a_named_check_of_no_kind_only_connects_to_http2_servers() {
    let kinds = |named: &str| {
        let src = format!(
            "checks:\n  it: {named}\nsites:\n  a.test:\n    to: [\"h2c://10.0.0.1:80\", {{addr: \"h2c://10.0.0.2:80\", check: it}}]\n    health: it\n  b.test:\n    to: [\"10.0.0.3:80\"]\n    health: it\n"
        );
        let c = from_yaml(&src, "t.yaml").unwrap();
        let of = |site: usize| {
            let Action::Proxy(p) = &c.sites[site].routes[0].action else { panic!("not a proxy") };
            p.clone()
        };
        let base = of(0).backends[1].check.clone().unwrap().base.unwrap();
        [of(0).health.kind, base.kind, of(1).health.kind]
    };
    assert_eq!(kinds("{every: 1s}"), [CheckKind::Tcp, CheckKind::Tcp, CheckKind::Http]);
    assert_eq!(kinds("{path: /up}"), [CheckKind::Http, CheckKind::Http, CheckKind::Http]);
}

#[test]
fn a_check_has_a_name_that_can_be_written() {
    for name in ["off", "\"a b\"", "\"a/b\""] {
        let src = format!("checks:\n  {name}: {{path: /up}}\nsites:\n  a.test: {{to: \"10.0.0.1:80\"}}\n");
        let err = from_yaml(&src, "t.yaml").map_err(|e| format!("{e:?}")).unwrap_err();
        assert!(err.contains("неверное имя проверки"), "{name}: {err}");
    }
}

#[test]
fn a_server_refines_the_named_check_with_use() {
    let c = server_check("{use: web, every: 1s, rise: 4}").unwrap().expect("a check");
    assert_eq!(c.base_name.as_deref(), Some("web"));
    assert_eq!(c.base.expect("named base").path.as_deref(), Some("/up"));
    assert_eq!((c.every, c.rise), (Some(Duration::from_secs(1)), Some(4)));
}

#[test]
fn use_of_a_check_that_is_off_is_an_error() {
    let err = server_check("{use: off-one, every: 1s}").unwrap_err();
    assert!(err.contains("off-one"), "{err}");
}

#[test]
fn use_of_an_unknown_name_is_an_error() {
    assert!(server_check("{use: nope}").unwrap_err().contains("nope"));
}

#[test]
fn a_server_that_names_a_check_remembers_the_name() {
    assert_eq!(server_check("web").unwrap().expect("a check").base_name.as_deref(), Some("web"));
}
