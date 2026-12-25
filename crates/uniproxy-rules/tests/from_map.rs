//! `set-vars-from-map`: a file of key and value pairs sets one variable per entry.

use crate::common;

use std::path::PathBuf;
use std::sync::RwLock;

use common::*;
use uniproxy_acl::sample::Sample;
use uniproxy_rules::{Phase, Verdict, vars};

/// The limit `tune.vars.from-map.max` is process-wide: the test that sets it holds the write
/// lock, and every other test that parses a map holds the read lock.
static LIMIT: RwLock<()> = RwLock::new(());

/// A map file of its own, removed when it is dropped.
struct MapFile(PathBuf);

impl MapFile {
    fn new(tag: &str, text: &str) -> MapFile {
        let path = std::env::temp_dir().join(format!("uniproxy-from-map-{tag}-{}.map", std::process::id()));
        std::fs::write(&path, text).expect("write the map");
        MapFile(path)
    }

    /// The rule text, with a type when `kind` is not empty. Leaked: a test's rule lives as long
    /// as the test.
    fn rule(&self, scope: &str, kind: &str) -> &'static str {
        let kind = if kind.is_empty() { String::new() } else { format!(",{kind}") };
        Box::leak(format!("set-vars-from-map({scope},{}{kind})", self.0.display()).into_boxed_str())
    }
}

impl Drop for MapFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn var(edits: &uniproxy_rules::Edits, name: &str) -> Option<Sample<'static>> {
    edits.var(name).cloned()
}

fn text(s: &str) -> Option<Sample<'static>> {
    Some(Sample::Str(std::borrow::Cow::Owned(s.as_bytes().to_vec())))
}

#[test]
fn str_is_the_default_and_keeps_embedded_spaces() {
    let _g = LIMIT.read().unwrap();
    let map = MapFile::new("str", "plan free\nnote hello big world\n");
    let rs = parse(Phase::Request, &[map.rule("txn", "")]).expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(v, Verdict::Continue);
    assert_eq!(var(&edits, "txn.plan"), text("free"));
    assert_eq!(var(&edits, "txn.note"), text("hello big world"));
}

#[test]
fn int_takes_strict_integers_and_skips_the_rest() {
    let _g = LIMIT.read().unwrap();
    let map = MapFile::new("int", "count 12\nneg -3\nplus +4\nbad 12x\nempty -\n");
    let rs = parse(Phase::Request, &[map.rule("req", "int")]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(var(&edits, "req.count"), Some(Sample::Int(12)));
    assert_eq!(var(&edits, "req.neg"), Some(Sample::Int(-3)));
    assert_eq!(var(&edits, "req.plus"), Some(Sample::Int(4)));
    assert_eq!(var(&edits, "req.bad"), None, "trailing garbage is not an integer");
    assert_eq!(var(&edits, "req.empty"), None, "a sign alone is not an integer");
}

#[test]
fn bool_takes_true_false_in_any_case_and_0_or_1() {
    let _g = LIMIT.read().unwrap();
    let map = MapFile::new("bool", "on TRUE\nno False\none 1\nzero 0\nodd 2\nword yes\n");
    let rs = parse(Phase::Request, &[map.rule("txn", "bool")]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(var(&edits, "txn.on"), Some(Sample::Bool(true)));
    assert_eq!(var(&edits, "txn.no"), Some(Sample::Bool(false)));
    assert_eq!(var(&edits, "txn.one"), Some(Sample::Bool(true)));
    assert_eq!(var(&edits, "txn.zero"), Some(Sample::Bool(false)));
    assert_eq!(var(&edits, "txn.odd"), None);
    assert_eq!(var(&edits, "txn.word"), None);
}

#[test]
fn a_name_that_is_not_a_variable_name_is_skipped_and_the_rest_go_on() {
    let _g = LIMIT.read().unwrap();
    let map = MapFile::new("names", "bad-name x\ngood_name y\n");
    let rs = parse(Phase::Request, &[map.rule("txn", "")]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(var(&edits, "txn.bad-name"), None, "a dash is not in the name");
    assert_eq!(var(&edits, "txn.good_name"), text("y"));
}

#[test]
fn the_variables_are_there_for_the_rules_that_follow() {
    let _g = LIMIT.read().unwrap();
    let map = MapFile::new("follow", "plan free\n");
    let rs = parse(Phase::Request, &[map.rule("txn", ""), "set-header X-Plan %[var(txn.plan)]"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    let headers = edits.request_headers().expect("set");
    assert_eq!(headers.last().map(|(n, v)| (n.as_slice(), v.as_slice())), Some((&b"X-Plan"[..], &b"free"[..])));
}

#[test]
fn only_the_entries_up_to_the_limit_are_processed() {
    let _w = LIMIT.write().unwrap();
    let map = MapFile::new("limit", "a 1\nb 2\nc 3\n");
    vars::set_from_map_max(2);
    let parsed = parse(Phase::Request, &[map.rule("txn", "int")]);
    vars::set_from_map_max(100);
    let (_, edits) = run(&parsed.expect("parses"), &request());
    assert_eq!(var(&edits, "txn.a"), Some(Sample::Int(1)));
    assert_eq!(var(&edits, "txn.b"), Some(Sample::Int(2)));
    assert_eq!(var(&edits, "txn.c"), None, "the third entry is beyond the limit");
}

#[test]
fn zero_entries_processes_nothing() {
    let _w = LIMIT.write().unwrap();
    let map = MapFile::new("zero", "a 1\n");
    vars::set_from_map_max(0);
    let parsed = parse(Phase::Request, &[map.rule("txn", "int")]);
    vars::set_from_map_max(100);
    let (_, edits) = run(&parsed.expect("parses"), &request());
    assert_eq!(var(&edits, "txn.a"), None);
}

#[test]
fn a_scope_that_is_not_one_of_five_is_an_error() {
    let map = MapFile::new("scope", "a 1\n");
    let e = parse_err(Phase::Request, map.rule("proc", ""));
    assert_eq!(e.message, "invalid scope 'proc', must be one of: sess, txn, req, res, check");
}

#[test]
fn a_scope_the_phase_cannot_write_is_an_error() {
    let map = MapFile::new("phase", "a 1\n");
    let e = parse_err(Phase::TcpRequestConnection, map.rule("txn", ""));
    assert!(e.message.contains("cannot be set in tcp-request connection"), "{}", e.message);
}

#[test]
fn a_map_with_one_column_is_an_error_at_the_rule() {
    let map = MapFile::new("one", "only-keys\n");
    let e = parse_err(Phase::Request, map.rule("txn", ""));
    assert!(e.message.contains("two-column"), "{}", e.message);
}

#[test]
fn a_missing_map_file_is_an_error_at_the_rule() {
    let e = parse_err(Phase::Request, "set-vars-from-map(txn,/nonexistent/uniproxy-no-such.map)");
    assert!(!e.message.is_empty());
}

#[test]
fn an_unknown_type_and_extra_arguments_are_errors() {
    let map = MapFile::new("types", "a 1\n");
    let e = parse_err(Phase::Request, map.rule("txn", "float"));
    assert_eq!(e.message, "unknown value type 'float', must be str, int or bool");
    let e = parse_err(Phase::Request, &format!("{} extra", map.rule("txn", "")));
    assert_eq!(e.message, "unexpected argument 'extra'");
}

#[test]
fn it_is_valid_in_tcp_rules_that_may_write_variables() {
    let _g = LIMIT.read().unwrap();
    let map = MapFile::new("tcp", "a 7\n");
    parse(Phase::TcpRequestSession, &[map.rule("sess", "int")]).expect("parses");
}
