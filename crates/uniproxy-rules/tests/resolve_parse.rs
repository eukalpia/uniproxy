//! `do-resolve`: its parsing, and the lookup that the evaluation waits for: the answer is kept in
//! the edits, and the rule sets the variable once it is there.

use crate::common::*;

use std::net::IpAddr;

use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::{Answer, Edits, Lookup, Phase, Question, Suspend, TcpVerdict, Verdict};

/// The value that `add-header X-Ip` has written.
fn x_ip(edits: &Edits) -> Option<Vec<u8>> {
    edits.request_headers()?.iter().find(|(n, _)| n.eq_ignore_ascii_case(b"x-ip")).map(|(_, v)| v.clone())
}

fn lookup(name: &str, ipv4_first: bool) -> Question {
    Question::Address(Lookup { resolvers: "mydns".into(), name: name.into(), ipv4_first })
}

fn localhost() -> Answer {
    Answer::Address(Some("127.0.0.1".parse::<IpAddr>().unwrap()))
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

/// With `inspect-delay` a name that has not come yet is waited for, and nobody is asked about a part of it.
#[test]
fn tcp_content_waits_for_the_bytes_that_the_name_is_in() {
    let rs = parse(Phase::TcpRequestContent, &["inspect-delay 5s", "do-resolve(sess.ip,mydns,ipv4) req.payload(0,8),lower"]).unwrap();
    let sent = |bytes: &[u8]| TestCtx { req_payload: Some(bytes.to_vec()), ..TestCtx::get("/a") };
    let mut scratch = Scratch::default();
    let mut edits = Edits::default();
    for part in [&b""[..], b"app."] {
        assert_eq!(rs.eval_tcp(&sent(part), &mut scratch, &mut edits, false), TcpVerdict::NeedMoreData);
        assert_eq!((edits.suspended(), edits.wanted()), (None, None));
    }
    assert_eq!(rs.eval_tcp(&sent(b"app.test"), &mut scratch, &mut edits, false), TcpVerdict::NeedMoreData);
    assert_eq!((edits.suspended(), edits.wanted()), (Some(Suspend::Lookup), Some(&lookup("app.test", true))));
    // When the time is over, there is no name, and the rules after it go on.
    let mut edits = Edits::default();
    assert_eq!(rs.eval_tcp(&sent(b"app."), &mut scratch, &mut edits, true), TcpVerdict::Continue);
    assert_eq!((edits.suspended(), edits.wanted()), (None, None));
}

#[test]
fn tcp_content_waits_for_the_lookup_and_then_sets_the_variable() {
    let rs = parse(Phase::TcpRequestContent, &["do-resolve(sess.ip,mydns,ipv4) str(app.test)", "set-var(sess.seen) str(yes) if { var(sess.ip) -m found }"]).unwrap();
    let ctx = TestCtx::get("/a");
    let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
    assert_eq!(rs.eval_tcp(&ctx, &mut scratch, &mut edits, true), TcpVerdict::NeedMoreData);
    assert_eq!((edits.suspended(), edits.wanted()), (Some(Suspend::Lookup), Some(&lookup("app.test", true))));
    edits.learn(lookup("app.test", true), localhost());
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
    assert_eq!(edits.wanted(), Some(&lookup("app.test", true)));
    assert!(edits.request_headers().is_none(), "nothing is added before the answer");

    edits.learn(lookup("app.test", true), localhost());
    assert_eq!(rs.eval_from(&ctx, &mut scratch, &mut edits, 0), Verdict::Continue);
    assert_eq!(edits.suspended(), None);
    assert_eq!(x_ip(&edits).as_deref(), Some(&b"127.0.0.1"[..]), "the address is in the variable");
}

/// The converters of the rule write once, and what they have written is there afterwards.
#[test]
fn what_the_converters_of_a_lookup_write_is_kept() {
    let rule = "do-resolve(sess.ip,mydns,ipv4) str(app.test),set-var(sess.name)";
    for answer in [localhost(), Answer::Address(None)] {
        let rs = parse(Phase::Request, &[rule]).unwrap();
        let ctx = TestCtx::get("/a");
        let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
        assert_eq!(rs.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
        edits.learn(lookup("app.test", true), answer.clone());
        assert_eq!(rs.eval_from(&ctx, &mut scratch, &mut edits, 0), Verdict::Continue);
        assert!(edits.suspended().is_none() && edits.var("sess.name").is_some());

        let rs = parse(Phase::TcpRequestContent, &[rule]).unwrap();
        let mut edits = Edits::default();
        assert_eq!(rs.eval_tcp(&ctx, &mut scratch, &mut edits, true), TcpVerdict::NeedMoreData);
        edits.learn(lookup("app.test", true), answer);
        assert_eq!(rs.eval_tcp(&ctx, &mut scratch, &mut edits, true), TcpVerdict::Continue);
        assert!(edits.var("sess.name").is_some());
    }
}

#[test]
fn a_name_without_an_address_leaves_the_variable_unset_and_does_not_wait() {
    let rs = parse(Phase::Request, &["do-resolve(txn.ip,mydns,ipv4) req.hdr(host),host_only", "add-header X-Ip %[var(txn.ip)]"]).unwrap();
    let ctx = TestCtx::get("/a").header("Host", "nobody.test");
    let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
    assert_eq!(rs.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    edits.learn(lookup("nobody.test", true), Answer::Address(None));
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
    assert_eq!((edits.suspended(), edits.wanted()), (None, None));
}

#[test]
fn do_ocsp_request_needs_a_variable_for_the_standing() {
    parse_ok(Phase::Request, "do-ocsp-request status-var txn.s");
    parse_ok(Phase::Request, "do-ocsp-request reason-var txn.r status-var txn.s if { ssl_c_used }");
    parse_ok(Phase::TcpRequestContent, "do-ocsp-request status-var sess.s reason-var sess.r");
    for (bad, says) in [
        ("do-ocsp-request", "expects 'status-var"),
        ("do-ocsp-request reason-var txn.r", "expects 'status-var"),
        ("do-ocsp-request status-var", "<varname>"),
        ("do-ocsp-request status-var bad-name", "invalid variable name"),
        ("do-ocsp-request status-var txn.s deny", "unknown argument 'deny'"),
        ("do-ocsp-request status-var txn.s status-var txn.t", "is given twice"),
    ] {
        let e = parse_err(Phase::Request, bad);
        assert!(e.message.contains(says), "{bad}: {}", e.message);
    }
    let e = parse_err(Phase::Response, "do-ocsp-request status-var txn.s");
    assert!(e.message.contains("not valid in"), "{}", e.message);
}

#[test]
fn the_rules_wait_for_the_standing_of_the_certificate() {
    let lines = ["do-ocsp-request status-var txn.s reason-var txn.r", "deny if { var(txn.s) -m str revoked }", "add-header X-Ip %[var(txn.s)]/%[var(txn.r)]"];
    let rs = parse(Phase::Request, &lines).unwrap();
    assert!(rs.checks_certs());
    let ctx = TestCtx { client_cert: Some(b"DER".to_vec()), ..TestCtx::get("/a") };
    let asked = Question::Revocation { cert: b"DER".to_vec(), chain: None };
    for (standing, reason, denied) in [("good", 0, false), ("unknown", 7, false), ("revoked", 0, true)] {
        let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
        assert_eq!(rs.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
        assert_eq!((edits.suspended(), edits.resume_at(), edits.wanted()), (Some(Suspend::Lookup), 0, Some(&asked)));
        edits.learn(asked.clone(), Answer::Revocation { standing, reason });
        let verdict = rs.eval_from(&ctx, &mut scratch, &mut edits, 0);
        assert_eq!((edits.suspended(), matches!(verdict, Verdict::Respond(_))), (None, denied), "{standing}");
        if !denied {
            assert_eq!(x_ip(&edits), Some(format!("{standing}/{reason}").into_bytes()));
        }
    }
}

#[test]
fn a_client_without_a_certificate_is_not_waited_for() {
    let rs = parse(Phase::Request, &["do-ocsp-request status-var txn.s reason-var txn.r", "add-header X-Ip %[var(txn.s)]/%[var(txn.r)]"]).unwrap();
    let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
    assert_eq!(rs.eval(&TestCtx::get("/a"), &mut scratch, &mut edits), Verdict::Continue);
    assert_eq!((edits.suspended(), x_ip(&edits).as_deref()), (None, Some(&b"inapplicable/0"[..])));
}
