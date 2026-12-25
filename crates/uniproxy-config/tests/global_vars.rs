//! `set_vars` and `limits.vars`: the process variables of the global section and the sizes of
//! the variables.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{VarLimits, VarValue};

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

#[test]
fn set_vars_keep_their_order_and_their_kind() {
    let src = format!(
        "set_vars:\n  - {{ name: proc.build, expr: \"env(BUILD)\" }}\n  - {{ name: proc.host, fmt: \"%H\" }}\n{SITE}"
    );
    let c = from_yaml(&src, "t.yaml").unwrap();
    assert_eq!(c.global_vars.len(), 2);
    assert_eq!(c.global_vars[0].name, "proc.build");
    assert_eq!(c.global_vars[0].value, VarValue::Expr("env(BUILD)".into()));
    assert_eq!(c.global_vars[1].value, VarValue::Fmt("%H".into()));
}

#[test]
fn a_global_variable_is_of_the_process_only() {
    for bad in ["txn.x", "sess.x", "x", "proc."] {
        let src = format!("set_vars:\n  - {{ name: \"{bad}\", expr: \"env(A)\" }}\n{SITE}");
        let errs = from_yaml(&src, "t.yaml").unwrap_err();
        assert_eq!(errs.len(), 1, "{bad}: {errs:?}");
        assert_eq!(errs[0].line, 2, "{bad}");
    }
}

#[test]
fn a_set_var_needs_exactly_one_of_expr_and_fmt() {
    for item in ["{ name: proc.a }", "{ name: proc.a, expr: \"env(A)\", fmt: \"%H\" }"] {
        let src = format!("set_vars:\n  - {item}\n{SITE}");
        assert!(from_yaml(&src, "t.yaml").is_err(), "{item}");
    }
}

#[test]
fn the_sizes_of_the_variables_are_in_bytes_and_zero_is_none() {
    let src = format!("limits:\n  vars: {{ global: 1m, proc: 0, sess: 4096, txn: 100, reqres: 16k, check: 200 }}\n{SITE}");
    let c = from_yaml(&src, "t.yaml").unwrap();
    assert_eq!(
        c.limits.vars,
        VarLimits { global: 1 << 20, proc: 0, sess: 4096, txn: 100, reqres: 16 << 10, check: 200, from_map_max: 100 }
    );
}

#[test]
fn without_them_nothing_is_limited() {
    let c = from_yaml(SITE, "t.yaml").unwrap();
    assert_eq!(c.limits.vars, VarLimits::default());
    assert!(c.global_vars.is_empty());
}

#[test]
fn a_size_that_is_not_a_size_is_refused_at_its_place() {
    let src = format!("limits:\n  vars:\n    txn: lots\n{SITE}");
    let errs = from_yaml(&src, "t.yaml").unwrap_err();
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].line, 3);
}

#[test]
fn the_entries_of_set_vars_from_map_per_rule_are_at_most_100_unless_told_and_zero_is_none() {
    let c = from_yaml(&format!("limits:\n  vars: {{ from_map_max: 7 }}\n{SITE}"), "t.yaml").unwrap();
    assert_eq!(c.limits.vars.from_map_max, 7);
    assert_eq!(VarLimits::default().from_map_max, 100);
    assert_eq!(from_yaml(&format!("limits:\n  vars: {{ from_map_max: 0 }}\n{SITE}"), "t.yaml").unwrap().limits.vars.from_map_max, 0);
    for bad in ["4294967296", "-1"] {
        let src = format!("limits:\n  vars: {{ from_map_max: {bad} }}\n{SITE}");
        assert!(from_yaml(&src, "t.yaml").is_err(), "{bad} must be refused");
    }
}
