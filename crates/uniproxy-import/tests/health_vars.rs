//! Check steps with formats and variables: `send-lf`, `send-binary-lf`, `set-var`,
//! `set-var-fmt`, `unset-var` (tcp-check and http-check), `uri-lf`, `body`, `body-lf`.

use crate::common::*;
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

const SERVERS: &str = "    server s1 10.0.0.1:8080 check\n";

fn health(src: &str) -> HealthCheck {
    let (cfg, _) = ok(src);
    only_proxy(&cfg, "a.example.com").health
}

#[test]
fn tcp_check_send_lf_and_send_binary_lf_are_format_steps() {
    let backend = "    option tcp-check\n    tcp-check send-lf \"%ci %%\"\n    tcp-check send-binary-lf 0d0a\n";
    let h = health(&app(backend, SERVERS));
    assert_eq!(h.tcp_steps, vec![TcpStep::SendFmt("%ci %%".into()), TcpStep::SendBinaryFmt("0d0a".into())]);
}

#[test]
fn tcp_check_set_var_takes_its_scope_conditions_and_expression() {
    let backend = "    option tcp-check\n    tcp-check set-var(check.port,ifnotempty,ifgt) int(1234)\n    tcp-check set-var-fmt(proc.name) \"%H\"\n    tcp-check unset-var(check.port)\n";
    let h = health(&app(backend, SERVERS));
    assert_eq!(
        h.tcp_steps,
        vec![
            TcpStep::Var(VarAction::Set {
                name: "check.port".into(),
                conds: vec![VarCond::IfNotEmpty, VarCond::IfGt],
                value: VarValue::Expr("int(1234)".into()),
            }),
            TcpStep::Var(VarAction::Set { name: "proc.name".into(), conds: vec![], value: VarValue::Fmt("%H".into()) }),
            TcpStep::Var(VarAction::Unset { name: "check.port".into() }),
        ]
    );
}

#[test]
fn an_expression_with_quotes_keeps_them() {
    let backend = "    option tcp-check\n    tcp-check set-var(check.s) str(\"a b\")\n";
    let h = health(&app(backend, SERVERS));
    let TcpStep::Var(VarAction::Set { value: VarValue::Expr(e), .. }) = &h.tcp_steps[0] else { panic!("{:?}", h.tcp_steps) };
    assert_eq!(e, "str(\"a b\")");
}

#[test]
fn a_session_variable_in_a_tcp_check_is_accepted() {
    let backend = "    option tcp-check\n    tcp-check set-var(sess.x) int(1)\n";
    assert_eq!(health(&app(backend, SERVERS)).tcp_steps.len(), 1);
}

#[test]
fn unset_var_with_a_value_is_an_error() {
    let backend = "    option tcp-check\n    tcp-check unset-var(check.x) 1\n";
    let src = app(backend, SERVERS);
    let d = fail(&src);
    assert!(has_error(&d, line_of(&src, "    tcp-check unset-var"), "unset-var: лишние аргументы"), "{d:#?}");
}

#[test]
fn http_check_variables_come_before_the_request_and_map_to_vars() {
    let backend = "    option httpchk GET /up\n    http-check set-var(check.id) str(abc)\n    http-check send uri-lf /%[var(check.id)] body-lf \"x=%[var(check.id)]\"\n    http-check expect status 200\n";
    let h = health(&app(backend, SERVERS));
    assert_eq!(h.vars.len(), 1);
    assert_eq!(h.path_fmt.as_deref(), Some("/%[var(check.id)]"));
    assert_eq!(h.body, Some(HttpBody::Fmt("x=%[var(check.id)]".into())));
}

#[test]
fn http_check_body_text_is_a_plain_body() {
    let backend = "    option httpchk POST /up\n    http-check send body hello\n";
    let h = health(&app(backend, SERVERS));
    assert_eq!(h.body, Some(HttpBody::Text("hello".into())));
}

/// A variable set between a send and its expect is read by the next request, as the expect does not
/// read variables: it is the variable of the connection after.
#[test]
fn http_check_set_var_between_send_and_expect_is_for_the_next_request() {
    let backend = "    http-check connect\n    http-check send meth GET uri /up\n    http-check set-var(check.x) int(1)\n    http-check expect status 200\n    http-check connect\n    http-check send meth GET uri /b\n";
    let (cfg, _) = ok(&app(backend, SERVERS));
    let h = only_proxy(&cfg, "a.example.com").health;
    assert!(h.vars.is_empty(), "{:?}", h.vars);
    assert_eq!(h.then.len(), 1);
    assert_eq!(h.then[0].probe.vars.len(), 1);
}

/// `sess` is a scope of a check: its variables live for one run, as `check` ones do here.
#[test]
fn http_check_sess_variables_are_accepted() {
    let backend = "    option httpchk GET /up\n    http-check set-var(sess.x) int(1)\n    http-check send meth GET\n";
    let (cfg, _) = ok(&app(backend, SERVERS));
    let h = only_proxy(&cfg, "a.example.com").health;
    assert_eq!(h.vars.len(), 1);
}

#[test]
fn http_only_rules_in_a_tcp_check_are_a_warning() {
    let backend = "    option tcp-check\n    http-check set-var(check.x) int(1)\n";
    let (cfg, d) = ok(&app(backend, SERVERS));
    let _ = cfg;
    assert!(d.iter().any(|x| x.severity == Severity::Warning && x.message.contains("http-check без option httpchk")), "{d:#?}");
}

#[test]
fn a_healthcheck_section_takes_variables_too() {
    let top = "healthcheck hc1\n    type tcp-check\n    tcp-check set-var(proc.n) int(3)\n    tcp-check send-lf \"%[var(proc.n)]\\r\\n\"\n";
    let src = format!("{top}{}", app("", "    server s1 10.0.0.1:8080 check healthcheck hc1\n"));
    let (cfg, _) = ok(&src);
    let base = only_proxy(&cfg, "a.example.com").backends[0].check.clone().unwrap().base.unwrap();
    assert_eq!(base.tcp_steps.len(), 2);
}

fn line_of(src: &str, start: &str) -> usize {
    src.lines().position(|l| l.starts_with(start)).unwrap() + 1
}

#[test]
fn http_check_set_var_fmt_and_unset_var_map_to_vars() {
    let backend = "    option httpchk GET /up\n    http-check set-var-fmt(check.name) \"%H\"\n    http-check unset-var(check.name)\n    http-check send uri /up\n";
    let h = health(&app(backend, SERVERS));
    assert_eq!(
        h.vars,
        vec![
            VarAction::Set { name: "check.name".into(), conds: vec![], value: VarValue::Fmt("%H".into()) },
            VarAction::Unset { name: "check.name".into() },
        ]
    );
}
