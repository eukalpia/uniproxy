//! The global `set-var` and `set-var-fmt`: compiled at load, set before the first request, and
//! refused when they read a request.

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::sample::Sample;
use uniproxy_config::model::{GlobalVar, VarValue};
use uniproxy_core::global_vars::{compile, set};
use uniproxy_rules::vars::process_value;

fn var(name: &str, value: VarValue) -> GlobalVar {
    GlobalVar { name: name.to_owned(), value }
}

#[test]
fn a_global_expression_is_set_before_any_request() {
    let vars = [var("proc.gv_expr", VarValue::Expr("str(abc)".into()))];
    let compiled = compile(&vars, &AclSet::new()).unwrap();
    assert_eq!(process_value("proc.gv_expr"), None);
    set(&compiled).unwrap();
    assert_eq!(process_value("proc.gv_expr"), Some(Sample::Str(b"abc".to_vec().into())));
}

#[test]
fn a_global_format_is_set_too() {
    let vars = [var("proc.gv_fmt", VarValue::Fmt("a%[str(b)]c".into()))];
    set(&compile(&vars, &AclSet::new()).unwrap()).unwrap();
    assert_eq!(process_value("proc.gv_fmt"), Some(Sample::Str(b"abc".to_vec().into())));
}

#[test]
fn an_expression_that_reads_a_request_is_an_error_at_load() {
    let vars = [var("proc.gv_req", VarValue::Expr("req.hdr(host)".into()))];
    let err = compile(&vars, &AclSet::new()).err().expect("refused");
    assert!(err.contains("proc.gv_req") && err.contains("req.hdr"), "{err}");
}

#[test]
fn a_format_that_reads_a_request_is_an_error_at_load() {
    for fmt in ["%ci", "%HM", "%[req.hdr(host)]", "%H %[path]"] {
        let vars = [var("proc.gv_fmt_req", VarValue::Fmt(fmt.into()))];
        assert!(compile(&vars, &AclSet::new()).is_err(), "{fmt}");
    }
}

#[test]
fn an_expression_that_does_not_come_sets_nothing() {
    let vars = [var("proc.gv_none", VarValue::Expr("env(UNIPROXY_GV_SURELY_UNSET_1f3a)".into()))];
    set(&compile(&vars, &AclSet::new()).unwrap()).unwrap();
    assert_eq!(process_value("proc.gv_none"), None);
}

/// The examples of `set-var` and `set-var-fmt` in the manual.
#[test]
fn a_variable_can_be_made_of_those_before_it_and_of_the_process() {
    let vars = [
        var("proc.gv_prio", VarValue::Expr("int(100)".into())),
        var("proc.gv_threshold", VarValue::Expr("int(200),sub(proc.gv_prio)".into())),
        var("proc.gv_copy", VarValue::Expr("var(proc.gv_threshold)".into())),
        var("proc.gv_bootid", VarValue::Fmt("%pid|%t".into())),
        var("proc.gv_host", VarValue::Fmt("%H".into())),
    ];
    set(&compile(&vars, &AclSet::new()).unwrap()).unwrap();
    assert_eq!(process_value("proc.gv_threshold"), Some(Sample::Int(100)));
    assert_eq!(process_value("proc.gv_copy"), Some(Sample::Int(100)));
    let text = |name| match process_value(name) {
        Some(Sample::Str(text)) => String::from_utf8(text.into_owned()).unwrap(),
        other => panic!("{name}: {other:?}"),
    };
    let bootid = text("proc.gv_bootid");
    let (pid, date) = bootid.split_once('|').unwrap();
    assert_eq!(pid, std::process::id().to_string());
    assert!(date.len() == "25/Dec/2026:01:02:03.004".len() && date.contains("/20"), "{bootid}");
    assert_eq!(text("proc.gv_host"), uniproxy_io::hostname().unwrap());
}
