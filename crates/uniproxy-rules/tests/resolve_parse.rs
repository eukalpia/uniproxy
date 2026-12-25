//! `do-resolve`: its parsing, and the lookup that the evaluation waits for: the answer is kept in
//! the edits, and the rule sets the variable once it is there.

use crate::common::*;

use std::net::IpAddr;

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::{Edits, Lookup, Phase, Suspend, TcpVerdict, Verdict};

/// The value that `add-header X-Ip` has written.
fn x_ip(edits: &Edits) -> Option<Vec<u8>> {
    edits.request_headers()?.iter().find(|(n, _)| n.eq_ignore_ascii_case(b"x-ip")).map(|(_, v)| v.clone())
}

fn lookup(name: &str, ipv4_first: bool) -> Lookup {
    Lookup { resolvers: "mydns".into(), name: name.into(), ipv4_first }
}

#[test]
fn do_resolve_takes_a_variable_a_section_and_an_optional_family() {
    parse_ok(Phase::Request, "do-resolve(txn.ip,mydns,ipv4) hdr(host),host_only");
    parse_ok(Phase::Request, "do-resolve(txn.ip,mydns,ipv6) hdr(host),host_only");
    parse_ok(Phase::Request, "do-resolve(req.ip,mydns) hdr(host),host_only if { path /x }");
}

#[test]
fn do_resolve_says_what_is_missing_or_wrong() {
    let e = parse_err(Phase::Request, "do-resolve(txn.ip) hdr(host)");
    assert!(e.message.starts_with("do-resolve:"), "{}", e.message);
    let e = parse_err(Phase::Request, "do-resolve(txn.ip,mydns,ipv5) hdr(host)");
    assert!(e.message.contains("unknown option 'ipv5'"), "{}", e.message);
    let e = parse_err(Phase::Request, "do-resolve(txn.ip,mydns,ipv4,x) hdr(host)");
    assert!(e.message.starts_with("do-resolve:"), "{}", e.message);
    let e = parse_err(Phase::Request, "do-resolve(txn.ip,,ipv4) hdr(host)");
    assert!(e.message.starts_with("do-resolve:"), "{}", e.message);
    let e = parse_err(Phase::Request, "do-resolve(bad name,mydns) hdr(host)");
    assert!(e.message.contains("missing ')'"), "{}", e.message);
    let e = parse_err(Phase::Request, "do-resolve(bad-name,mydns) hdr(host)");
    assert!(e.message.contains("invalid variable name"), "{}", e.message);
}

#[test]
fn do_resolve_is_a_tcp_content_action_only() {
    parse_ok(Phase::TcpRequestContent, "do-resolve(sess.ip,mydns) str(app.test)");
    let e = parse_err(Phase::TcpRequestConnection, "do-resolve(sess.ip,mydns) str(app.test)");
    assert!(e.message.contains("not valid in tcp-request connection"), "{}", e.message);
}

#[test]
fn tcp_content_waits_for_the_lookup_and_then_sets_the_variable() {
    let rs = parse(Phase::TcpRequestContent, &["do-resolve(sess.ip,mydns,ipv4) str(app.test)", "set-var(sess.seen) str(yes) if { var(sess.ip) -m found }"]).unwrap();
    let ctx = TestCtx::get("/a");
    let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
    assert_eq!(rs.eval_tcp(&ctx, &mut scratch, &mut edits, true), TcpVerdict::NeedMoreData);
    assert_eq!((edits.suspended(), edits.wanted_lookup()), (Some(Suspend::Lookup), Some(&lookup("app.test", true))));
    edits.learn_lookup(lookup("app.test", true), Some("127.0.0.1".parse::<IpAddr>().unwrap()));
    assert_eq!(rs.eval_tcp(&ctx, &mut scratch, &mut edits, true), TcpVerdict::Continue);
    assert_eq!(edits.suspended(), None);
    assert_eq!(edits.var("sess.ip").map(|v| v.kind()), Some(uniproxy_acl::sample::Kind::Ip));
    assert!(edits.var("sess.seen").is_some(), "the rule after it sees the variable");
}

#[test]
fn the_evaluation_waits_for_the_lookup_and_then_sets_the_variable() {
    let rs = parse(Phase::Request, &["do-resolve(txn.ip,mydns,ipv4) req.hdr(host),host_only", "add-header X-Ip %[var(txn.ip)]"]).unwrap();
    let ctx = TestCtx::get("/a").header("Host", "app.test");
    let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
    assert_eq!(rs.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    assert_eq!((edits.suspended(), edits.resume_at()), (Some(Suspend::Lookup), 0));
    assert_eq!(edits.wanted_lookup(), Some(&lookup("app.test", true)));
    assert!(edits.request_headers().is_none(), "nothing is added before the answer");

    edits.learn_lookup(lookup("app.test", true), Some("127.0.0.1".parse::<IpAddr>().unwrap()));
    assert_eq!(rs.eval_from(&ctx, &mut scratch, &mut edits, 0), Verdict::Continue);
    assert_eq!(edits.suspended(), None);
    assert_eq!(x_ip(&edits).as_deref(), Some(&b"127.0.0.1"[..]), "the address is in the variable");
}

#[test]
fn a_name_without_an_address_leaves_the_variable_unset_and_does_not_wait() {
    let rs = parse(Phase::Request, &["do-resolve(txn.ip,mydns,ipv4) req.hdr(host),host_only", "add-header X-Ip %[var(txn.ip)]"]).unwrap();
    let ctx = TestCtx::get("/a").header("Host", "nobody.test");
    let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
    assert_eq!(rs.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    edits.learn_lookup(lookup("nobody.test", true), None);
    assert_eq!(rs.eval_from(&ctx, &mut scratch, &mut edits, 0), Verdict::Continue);
    assert_eq!(edits.suspended(), None);
    assert_eq!(x_ip(&edits).as_deref(), Some(&b""[..]), "no variable, no value");
}

#[test]
fn a_rule_without_a_name_does_not_look_anything_up() {
    let rs = parse(Phase::Request, &["do-resolve(txn.ip,mydns,ipv4) req.hdr(x-none),host_only"]).unwrap();
    let ctx = TestCtx::get("/a");
    let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
    assert_eq!(rs.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    assert_eq!((edits.suspended(), edits.wanted_lookup()), (None, None));
}
