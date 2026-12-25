//! A variable set from the request in a TCP content rule waits for the bytes it reads, as a
//! capture does: a value taken from a prefix that may still grow is not stored.

use crate::common::*;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::{Edits, Phase, RuleSet, TcpVerdict};

const CNT: Phase = Phase::TcpRequestContent;

fn parse_ok_list(phase: Phase, lines: &[&str]) -> RuleSet {
    match parse(phase, lines) {
        Ok(rs) => rs,
        Err(errs) => panic!("{lines:?} should parse, got {errs:?}"),
    }
}

fn with_request(payload: &[u8]) -> TestCtx {
    let mut c = TestCtx::get("/");
    c.req_payload = Some(payload.to_vec());
    c
}

fn eval(rs: &RuleSet, ctx: &TestCtx, edits: &mut Edits, final_call: bool) -> TcpVerdict {
    rs.eval_tcp(ctx, &mut Scratch::default(), edits, final_call)
}

#[test]
fn set_var_from_a_prefix_that_may_grow_waits() {
    let rs = parse_ok_list(CNT, &["inspect-delay 5s", "set-var(txn.p) req.payload(0,4)", "accept"]);
    let mut edits = Edits::default();
    assert_eq!(eval(&rs, &with_request(b"GE"), &mut edits, false), TcpVerdict::NeedMoreData);
    assert_eq!(edits.vars().count(), 0);
}

#[test]
fn set_var_fmt_from_a_prefix_that_may_grow_waits() {
    let rs = parse_ok_list(CNT, &["inspect-delay 5s", "set-var-fmt(txn.p) %[req.payload(0,4)]", "accept"]);
    let mut edits = Edits::default();
    assert_eq!(eval(&rs, &with_request(b"GE"), &mut edits, false), TcpVerdict::NeedMoreData);
    assert_eq!(edits.vars().count(), 0);
}

#[test]
fn set_var_takes_the_value_once_the_bytes_are_there() {
    let rs = parse_ok_list(CNT, &["inspect-delay 5s", "set-var(txn.p) req.payload(0,4)", "accept"]);
    let mut edits = Edits::default();
    assert_eq!(eval(&rs, &with_request(b"GET "), &mut edits, false), TcpVerdict::Accept);
    assert_eq!(edits.vars().count(), 1);
}
