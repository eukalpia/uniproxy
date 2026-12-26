//! The parsing and the evaluation of `normalize-uri`, `set-timeout`, `set-retries`,
//! `disable-l7-retry`, `pause` and `wait-for-body`: their errors, and the values they leave in
//! `Edits`.

use crate::common;

use common::*;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::{Phase, Suspend, TimeoutKind, Verdict};
use std::time::Duration;

fn msg(phase: Phase, line: &str) -> String {
    parse_err(phase, line).message
}

#[test]
fn normalize_uri_takes_one_known_normalizer() {
    for line in [
        "normalize-uri fragment-encode",
        "normalize-uri fragment-strip",
        "normalize-uri path-merge-slashes",
        "normalize-uri path-strip-dot",
        "normalize-uri path-strip-dotdot",
        "normalize-uri path-strip-dotdot full",
        "normalize-uri percent-decode-unreserved",
        "normalize-uri percent-decode-unreserved strict",
        "normalize-uri percent-to-uppercase",
        "normalize-uri percent-to-uppercase strict",
        "normalize-uri query-sort-by-name",
    ] {
        parse_ok(Phase::Request, line);
    }
    assert_eq!(msg(Phase::Request, "normalize-uri"), "'normalize-uri' needs a <normalizer> argument");
    assert_eq!(msg(Phase::Request, "normalize-uri path-strip"), "unknown normalizer 'path-strip'");
    let e = parse_err(Phase::Request, "normalize-uri path-strip-dot full");
    assert_eq!((e.offset, e.message.as_str()), (29, "unexpected argument 'full'"));
    let e = parse_err(Phase::Request, "normalize-uri path-strip-dotdot strict");
    assert_eq!(e.message, "unexpected argument 'strict'");
    let e = parse_err(Phase::Request, "normalize-uri query-sort-by-name x");
    assert_eq!(e.message, "unexpected argument 'x'");
}

#[test]
fn normalize_uri_is_a_request_rule_only() {
    assert_eq!(msg(Phase::Response, "normalize-uri path-strip-dot"), "'normalize-uri' is not valid in http-response rules");
    assert_eq!(msg(Phase::AfterResponse, "normalize-uri path-strip-dot"), "'normalize-uri' is not valid in http-after-response rules");
}

#[test]
fn set_timeout_takes_a_known_timeout_and_a_time_or_expression() {
    for line in [
        "set-timeout connect 2s",
        "set-timeout queue 250",
        "set-timeout server 1m",
        "set-timeout tarpit 300ms",
        "set-timeout tunnel 1h",
        "set-timeout server req.hdr(x),length,add(5)",
    ] {
        parse_ok(Phase::Request, line);
    }
    parse_ok(Phase::Request, "set-timeout client 5s");
    parse_ok(Phase::Response, "set-timeout server 2s");
    parse_ok(Phase::Response, "set-timeout client 2s");
    assert_eq!(
        msg(Phase::Response, "set-timeout connect 2s"),
        "only 'server' and 'client' have a use in http-response rules: the other timeouts are over when they run"
    );
    assert_eq!(msg(Phase::Request, "set-timeout read 5s"), "unknown timeout 'read'");
    assert_eq!(msg(Phase::Request, "set-timeout server"), "'set-timeout' needs a <time> or <expr> argument");
    assert_eq!(msg(Phase::Request, "set-timeout server 2147483648"), "time overflow (maximum value is 2147483647 ms or ~24.8 days)");
    parse_ok(Phase::Request, "set-timeout server 2147483647");
    let e = parse_err(Phase::Request, "set-timeout server 5s extra");
    assert_eq!(e.message, "unexpected argument 'extra'");
}

#[test]
fn set_timeout_is_not_valid_after_the_response() {
    assert_eq!(msg(Phase::AfterResponse, "set-timeout server 1s"), "'set-timeout' is not valid in http-after-response rules");
}

#[test]
fn set_retries_takes_a_count_or_an_expression() {
    parse_ok(Phase::Request, "set-retries 3");
    parse_ok(Phase::Request, "set-retries req.hdr(x),length");
    assert_eq!(msg(Phase::Request, "set-retries"), "'set-retries' needs a <int> or <expr> argument");
    assert_eq!(msg(Phase::Request, "set-retries 99999999999"), "the value must be an unsigned 32-bit integer");
    assert_eq!(msg(Phase::Response, "set-retries 1"), "'set-retries' is not valid in http-response rules");
}

#[test]
fn disable_l7_retry_takes_no_arguments() {
    parse_ok(Phase::Request, "disable-l7-retry");
    assert_eq!(msg(Phase::Request, "disable-l7-retry now"), "unexpected argument 'now'");
    assert_eq!(msg(Phase::Response, "disable-l7-retry"), "'disable-l7-retry' is not valid in http-response rules");
}

#[test]
fn pause_takes_a_time_or_an_expression_in_request_and_response() {
    parse_ok(Phase::Request, "pause 100ms");
    parse_ok(Phase::Response, "pause 2s");
    parse_ok(Phase::Request, "pause req.hdr(x),length,add(50)");
    assert_eq!(msg(Phase::Request, "pause"), "'pause' needs a <timeout> or <expr> argument");
    assert_eq!(msg(Phase::Request, "pause 3000000000"), "time overflow (maximum value is 2147483647 ms or ~24.8 days)");
    assert_eq!(msg(Phase::AfterResponse, "pause 1s"), "'pause' is not valid in http-after-response rules");
}

#[test]
fn wait_for_body_needs_a_time_and_takes_at_least() {
    parse_ok(Phase::Request, "wait-for-body time 200ms");
    parse_ok(Phase::Request, "wait-for-body time 2s at-least 4k");
    parse_ok(Phase::Request, "wait-for-body time 2s at-least 0");
    parse_ok(Phase::Request, "wait-for-body time 2s at-least 32k");
    assert_eq!(msg(Phase::Request, "wait-for-body time 2s at-least 33k"), "at most 32768 bytes of a body can be waited for");
    assert_eq!(msg(Phase::Request, "wait-for-body"), "'wait-for-body' needs a time <time> argument");
    assert_eq!(msg(Phase::Request, "wait-for-body at-least 4"), "expects 'time <time> [ at-least <bytes> ] [ use-large-buffer ] [ no-fail ]'");
    assert_eq!(msg(Phase::Request, "wait-for-body time"), "'wait-for-body' needs a <time> argument");
    assert_eq!(msg(Phase::Request, "wait-for-body time 5x"), "invalid time '5x'");
    assert_eq!(msg(Phase::Request, "wait-for-body time 2s at-least"), "'wait-for-body' needs a <bytes> argument");
    assert_eq!(msg(Phase::Request, "wait-for-body time 2s at-least 4q"), "invalid size '4q'");
    assert_eq!(msg(Phase::Request, "wait-for-body time 2s at-least 4 x"), "unexpected argument 'x'");
    assert_eq!(msg(Phase::Request, "wait-for-body time 2s no-fail 4"), "unexpected argument '4'");
    parse_ok(Phase::Request, "wait-for-body time 2s at-least 4 use-large-buffer no-fail");
    parse_ok(Phase::Response, "wait-for-body time 1s no-fail");
    assert_eq!(msg(Phase::AfterResponse, "wait-for-body time 1s"), "'wait-for-body' is not valid in http-after-response rules");
}

#[test]
fn the_time_actions_leave_their_values_in_edits() {
    let ctx = TestCtx::get("/a");
    let rs = parse_ok(Phase::Request, "set-timeout server 250ms");
    let (_, e) = run(&rs, &ctx);
    assert_eq!(e.timeout(TimeoutKind::Server), Some(Duration::from_millis(250)));
    assert_eq!(e.timeout(TimeoutKind::Connect), None);

    let rs = parse_ok(Phase::Request, "set-retries 4");
    assert_eq!(run(&rs, &ctx).1.retries(), Some(4));
    let rs = parse_ok(Phase::Request, "disable-l7-retry");
    assert!(run(&rs, &ctx).1.l7_retry_off());
}

#[test]
fn an_expression_time_that_is_not_a_number_is_ignored() {
    // The header is missing: the expression gives nothing, and the timeout stays as it was.
    let rs = parse_ok(Phase::Request, "set-timeout queue req.hdr(x),length,add(2147483700)");
    assert_eq!(run(&rs, &TestCtx::get("/a")).1.timeout(TimeoutKind::Queue), None);
    let ctx = TestCtx::get("/a").header("x", "abc");
    assert_eq!(
        run(&rs, &ctx).1.timeout(TimeoutKind::Queue),
        Some(Duration::from_millis(i32::MAX as u64)),
        "an expression is cut to i32::MAX ms"
    );
    let rs = parse_ok(Phase::Request, "set-retries req.hdr(x),length,sub(5)");
    assert_eq!(run(&rs, &TestCtx::get("/a").header("x", "1")).1.retries(), None, "a negative count is ignored");
}

#[test]
fn pause_and_wait_stop_the_evaluation_and_say_where_it_goes_on() {
    let rs = parse_ok(Phase::Request, "pause 150ms");
    let (v, e) = run(&rs, &TestCtx::get("/a"));
    assert_eq!(v, Verdict::Continue);
    assert_eq!(e.suspended(), Some(Suspend::Pause(Duration::from_millis(150))));
    assert_eq!(e.resume_at(), 1);

    let rs = parse_ok(Phase::Request, "wait-for-body time 300ms at-least 8");
    let (_, e) = run(&rs, &TestCtx::get("/a"));
    assert_eq!(e.suspended(), Some(Suspend::Body { time: Duration::from_millis(300), enough: 8, no_fail: false }));

    // A pause with an expression that gives nothing does not stop anything.
    let rs = parse(Phase::Request, &["pause req.hdr(x),length", "set-header X-Ran yes"]).unwrap();
    let (_, e) = run(&rs, &TestCtx::get("/a"));
    assert_eq!(e.suspended(), None);
    assert_eq!(e.request_headers().map(|h| h.len()), Some(1));
}

#[test]
fn a_rule_after_a_pause_runs_on_resume_and_the_rules_before_it_do_not_run_again() {
    use uniproxy_acl::conv::Scratch;
    use uniproxy_rules::Edits;
    let rs = parse(Phase::Request, &["set-header X-Before yes", "pause 10ms", "set-header X-After yes"]).unwrap();
    let ctx = TestCtx::get("/a");
    let mut scratch = Scratch::default();
    let mut edits = Edits::default();
    assert_eq!(rs.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    assert_eq!(edits.request_headers().map(|h| h.len()), Some(1), "only the rule before the pause ran");
    let next = edits.resume_at();
    assert_eq!(rs.eval_from(&ctx, &mut scratch, &mut edits, next), Verdict::Continue);
    assert_eq!(edits.suspended(), None, "the evaluation ran to its end");
    let names: Vec<_> = edits.request_headers().unwrap().iter().map(|(n, _)| String::from_utf8_lossy(n).into_owned()).collect();
    assert_eq!(names, ["X-Before", "X-After"]);
}

/// A request whose password is still being checked, until `known` is set.
struct Checking {
    base: TestCtx,
    known: std::cell::Cell<bool>,
    asked: std::cell::Cell<bool>,
}

impl uniproxy_acl::ctx::Ctx for Checking {
    fn method(&self) -> Option<&[u8]> {
        self.base.method()
    }
    fn http_auth(&self, _: &str) -> Option<&str> {
        self.asked.set(!self.known.get());
        self.known.get().then_some("bob")
    }
    fn undecided(&self) -> bool {
        self.asked.get()
    }
}

#[test]
fn a_rule_that_waits_for_an_answer_has_no_effect_until_it_is_here() {
    use uniproxy_acl::conv::Scratch;
    use uniproxy_rules::Edits;
    let cases = [
        ("deny if !{ http_auth(users) }", None),
        ("add-header X-Known %[http_auth(users)]", Some("X-Known")),
        ("redirect location /login if !{ http_auth(users) }", None),
    ];
    for (line, header) in cases {
        let rs = parse(Phase::Request, &["add-header X-First yes", line]).unwrap();
        let ctx = Checking { base: TestCtx::get("/a"), known: false.into(), asked: false.into() };
        let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
        assert_eq!(rs.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue, "{line}: not decided on a guess");
        assert_eq!((edits.suspended(), edits.resume_at()), (Some(Suspend::Answer), 1), "{line}");
        let names = |e: &Edits| e.request_headers().unwrap().iter().map(|(n, _)| String::from_utf8_lossy(n).into_owned()).collect::<Vec<_>>();
        assert_eq!(names(&edits), ["X-First"], "{line}: the rule has left nothing behind");

        ctx.known.set(true);
        ctx.asked.set(false);
        let next = edits.resume_at();
        assert_eq!(rs.eval_from(&ctx, &mut scratch, &mut edits, next), Verdict::Continue, "{line}");
        assert_eq!(edits.suspended(), None);
        assert_eq!(names(&edits), ["X-First"].into_iter().chain(header).collect::<Vec<_>>(), "{line}: every rule once");
    }
}

#[test]
fn an_lf_file_that_reads_http_auth_waits_for_the_answer() {
    use uniproxy_acl::conv::Scratch;
    use uniproxy_rules::Edits;
    let path = std::env::temp_dir().join(format!("uniproxy-rules-lffile-{}.txt", std::process::id()));
    std::fs::write(&path, "user=%[http_auth_group(users)]").unwrap();
    let line = format!("return status 200 content-type text/plain lf-file {}", path.display());
    let rs = parse(Phase::Request, &[&line]).unwrap();
    let _ = std::fs::remove_file(&path);

    let ctx = Checking { base: TestCtx::get("/a"), known: false.into(), asked: false.into() };
    let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
    assert_eq!(rs.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    assert_eq!((edits.suspended(), edits.resume_at()), (Some(Suspend::Answer), 0));

    ctx.known.set(true);
    ctx.asked.set(false);
    let next = edits.resume_at();
    match rs.eval_from(&ctx, &mut scratch, &mut edits, next) {
        Verdict::Respond(reply) => assert_eq!(reply.body, b"user=bob"),
        other => panic!("expected response after answer arrives, got {other:?}"),
    }
}

#[test]
fn a_strict_normalizer_refuses_a_bad_percent_sign_with_400() {
    let rs = parse_ok(Phase::Request, "normalize-uri percent-to-uppercase strict");
    match run(&rs, &TestCtx::get("/%zz")).0 {
        Verdict::Respond(r) => assert_eq!(r.status, 400),
        other => panic!("expected a 400, got {other:?}"),
    }
    let (v, e) = run(&rs, &TestCtx::get("/%aa"));
    assert_eq!((v, e.uri()), (Verdict::Continue, Some(&b"/%AA"[..])));
}

#[test]
fn normalize_uri_sets_the_target_for_the_rules_after_it() {
    let rs = parse(Phase::Request, &["normalize-uri path-merge-slashes", "normalize-uri path-strip-dotdot"]).unwrap();
    let (_, e) = run(&rs, &TestCtx::get("//a//b/../c"));
    assert_eq!(e.uri(), Some(&b"/a/c"[..]));
}

#[test]
fn a_name_that_depends_on_an_answer_is_looked_up_when_that_is_here() {
    use uniproxy_acl::conv::Scratch;
    use uniproxy_rules::{Edits, Lookup, Question};
    let rs = parse(Phase::Request, &["do-resolve(txn.ip,mydns,ipv4) http_auth_group(users)"]).unwrap();
    let ctx = Checking { base: TestCtx::get("/a"), known: false.into(), asked: false.into() };
    let (mut scratch, mut edits) = (Scratch::default(), Edits::default());
    assert_eq!(rs.eval(&ctx, &mut scratch, &mut edits), Verdict::Continue);
    assert_eq!((edits.suspended(), edits.resume_at()), (Some(Suspend::Answer), 0));
    ctx.known.set(true);
    ctx.asked.set(false);
    assert_eq!(rs.eval_from(&ctx, &mut scratch, &mut edits, 0), Verdict::Continue);
    let bob = Lookup { resolvers: "mydns".into(), name: "bob".into(), ipv4_first: true };
    assert_eq!((edits.suspended(), edits.wanted()), (Some(Suspend::Lookup), Some(&Question::Address(bob))));
}

#[test]
fn a_priority_is_an_expression_and_is_cut_to_its_limits() {
    let of = |lines: &[&str]| {
        let rs = parse(Phase::Request, lines).expect("parses");
        run(&rs, &TestCtx::get("/a").header("x", "-7")).1.priority().map(|p| (p.class(), p.offset_ms()))
    };
    assert_eq!(of(&["allow"]), None);
    assert_eq!(of(&["set-priority-class int(5)"]), Some((5, 0)));
    assert_eq!(of(&["set-priority-class req.hdr(x)", "set-priority-offset int(1500)"]), Some((-7, 1500)));
    assert_eq!(of(&["set-priority-class int(1)", "set-priority-class int(2)"]), Some((2, 0)), "the last one counts");
    assert_eq!(of(&["set-priority-class int(9999)", "set-priority-offset int(-99999999)"]), Some((2047, -524_287)));
    // Beyond 32 bits, where HAProxy keeps the low half of the number.
    assert_eq!(of(&["set-priority-class int(4294967297)"]), Some((2047, 0)));
    assert_eq!(of(&["set-priority-class req.hdr(none)"]), None, "no value changes nothing");
    // What the rules after it see.
    assert_eq!(of(&["set-priority-class int(3)", "set-priority-offset prio_class,mul(10)"]), Some((3, 30)));

    assert_eq!(msg(Phase::Request, "set-priority-class"), "'set-priority-class' needs a <expr> argument");
    assert_eq!(msg(Phase::Request, "set-priority-offset int(1) x"), "unexpected argument 'x'");
    assert_eq!(msg(Phase::Response, "set-priority-class int(1)"), "'set-priority-class' is not valid in http-response rules");
}
