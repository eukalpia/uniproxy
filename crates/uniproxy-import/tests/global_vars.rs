//! The global `set-var` and `set-var-fmt` and `tune.vars.*` of haproxy.cfg: `set_vars` and
//! `limits.vars` of the output.

use uniproxy_config::model::VarValue;

use crate::common::*;

const BACKEND: &str = "defaults\n\x20   mode http\nfrontend web\n\x20   bind :8080\n\x20   default_backend app\nbackend app\n\x20   server s1 10.0.0.1:8080\n";

#[test]
fn set_var_and_set_var_fmt_become_set_vars_in_order() {
    let (cfg, _) = ok(&format!("global\n\x20   set-var proc.build env(BUILD)\n\x20   set-var-fmt proc.host %H\n{BACKEND}"));
    assert_eq!(cfg.global_vars.len(), 2);
    assert_eq!(cfg.global_vars[0].name, "proc.build");
    assert_eq!(cfg.global_vars[0].value, VarValue::Expr("env(BUILD)".into()));
    assert_eq!(cfg.global_vars[1].value, VarValue::Fmt("%H".into()));
}

#[test]
fn a_global_variable_of_another_scope_is_an_error_at_its_line() {
    let d = fail("global\n\x20   set-var txn.x env(A)\n");
    assert!(has_error(&d, 2, "proc."));
}

#[test]
fn set_var_without_a_value_is_an_error() {
    let d = fail("global\n\x20   set-var proc.x\n");
    assert!(has_error(&d, 2, "значение"));
}

#[test]
fn the_tune_vars_sizes_come_across_as_limits() {
    let (cfg, _) = ok(&format!(
        "global\n\x20   tune.vars.global-max-size 1m\n\x20   tune.vars.txn-max-size 100\n\x20   tune.vars.reqres-max-size 0\n\x20   tune.vars.check-max-size 4k\n{BACKEND}"
    ));
    assert_eq!(cfg.limits.vars.global, 1 << 20);
    assert_eq!(cfg.limits.vars.txn, 100);
    assert_eq!(cfg.limits.vars.reqres, 0);
    assert_eq!(cfg.limits.vars.check, 4 << 10);
    assert_eq!(cfg.limits.vars.proc, 0);
}

#[test]
fn an_invalid_size_is_an_error_at_its_line() {
    let d = fail("global\n\x20   tune.vars.sess-max-size lots\n");
    assert!(has_error(&d, 2, "tune.vars.sess-max-size"));
}
