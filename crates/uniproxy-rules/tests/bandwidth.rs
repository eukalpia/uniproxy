//! `set-bandwidth-limit`: what it takes, and what it leaves for the stream.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_pace::{Limit, Limits, Rate, Way};
use uniproxy_rules::{Edits, Phase, Pos, RuleSet, TcpVerdict, Verdict};

const SECOND: Duration = Duration::from_secs(1);

fn rate(bytes: u64, period: Duration) -> Rate {
    Rate::new(bytes, period).unwrap()
}

/// `own` is for each stream, `all` for all with the same `x-key`, `odd` has a key that is no
/// expression.
fn acls() -> AclSet {
    let limits: Limits = [
        Limit::each("own", Way::Down, rate(1000, SECOND), 1460),
        Limit::together("all", Way::Up, rate(5000, SECOND), 1460, "req.hdr(x-key)"),
        Limit::together("first", Way::Up, rate(5000, SECOND), 1460, "req.payload(0,2)"),
        Limit::together("odd", Way::Up, rate(1, SECOND), 1460, "no_such_fetch"),
    ]
    .into_iter()
    .collect();
    AclSet::new().with_bandwidth(Arc::new(limits))
}

fn parse(phase: Phase, lines: &[&str]) -> Result<RuleSet, String> {
    let lines: Vec<(&str, Pos)> = lines.iter().map(|l| (*l, Pos { file: "t".into(), line: 1 })).collect();
    RuleSet::parse(&lines, &acls(), phase).map_err(|e| e[0].message.clone())
}

/// The limits after `lines`: name, rate and key.
fn left(lines: &[&str], ctx: &TestCtx) -> Vec<(String, Rate, String)> {
    let mut edits = Edits::default();
    let verdict = parse(Phase::Request, lines).unwrap().eval(ctx, &mut Scratch::default(), &mut edits);
    assert_eq!(verdict, Verdict::Continue);
    named(&edits)
}

fn named(edits: &Edits) -> Vec<(String, Rate, String)> {
    edits.bandwidth().iter().map(|b| (b.limit.name().to_owned(), b.rate, String::from_utf8(b.key.clone()).unwrap())).collect()
}

fn own(bytes: u64, period: Duration) -> Vec<(String, Rate, String)> {
    vec![("own".into(), rate(bytes, period), String::new())]
}

#[test]
fn a_limit_keeps_its_rate_unless_the_rule_has_another() {
    let ctx = TestCtx::get("/").header("x-speed", "300").header("x-time", "2000").header("x-none", "0");
    assert_eq!(left(&["set-bandwidth-limit own"], &ctx), own(1000, SECOND));
    assert_eq!(left(&["set-bandwidth-limit own limit 2k period 5s"], &ctx), own(2048, 5 * SECOND));
    assert_eq!(left(&["set-bandwidth-limit own period 500 limit 700"], &ctx), own(700, SECOND / 2));
    assert_eq!(left(&["set-bandwidth-limit own limit req.hdr(x-speed),add(1) period req.hdr(x-time),add(0)"], &ctx), own(301, 2 * SECOND));
    // Nothing usable: as configured.
    assert_eq!(left(&["set-bandwidth-limit own limit req.hdr(nothing),add(0) period req.hdr(x-none),add(0)"], &ctx), own(1000, SECOND));
}

#[test]
fn the_last_rule_for_a_limit_counts() {
    let ctx = TestCtx::get("/internal").header("x-key", "k1");
    let rules = [
        "set-bandwidth-limit own limit 9 period 9s",
        "set-bandwidth-limit all",
        "set-bandwidth-limit own limit 100 if { path_beg /internal }",
        "set-bandwidth-limit own limit 7 if { path_beg /other }",
    ];
    let mut both = own(100, SECOND);
    both.push(("all".into(), rate(5000, SECOND), "k1".into()));
    assert_eq!(left(&rules, &ctx), both);
}

#[test]
fn without_a_key_there_is_no_limit() {
    assert_eq!(left(&["set-bandwidth-limit all"], &TestCtx::get("/")), []);
}

#[test]
fn a_wrong_rule_says_what_is_wrong() {
    let error = |line: &str| parse(Phase::Request, &[line]).map(drop).unwrap_err();
    assert_eq!(error("set-bandwidth-limit"), "'set-bandwidth-limit' needs a <name> argument");
    assert_eq!(error("set-bandwidth-limit what"), "no bandwidth limit has the name 'what'");
    assert_eq!(error("set-bandwidth-limit own speed 1"), "unexpected argument 'speed': expects 'limit' or 'period'");
    assert_eq!(error("set-bandwidth-limit own limit"), "'set-bandwidth-limit' needs a <size> or <expr> argument");
    assert_eq!(error("set-bandwidth-limit own limit 5q"), "invalid size '5q'");
    assert_eq!(error("set-bandwidth-limit all limit 5k"), "'all' is shared by many streams, so a rule cannot change its limit");
    assert_eq!(error("set-bandwidth-limit all period 5s"), "'all' is shared by many streams, so a rule cannot change its period");
    assert!(error("set-bandwidth-limit odd").starts_with("the key of the bandwidth limit 'odd', no_such_fetch: "));
    assert!(parse(Phase::Response, &["set-bandwidth-limit own"]).is_ok());
    assert!(parse(Phase::AfterResponse, &["set-bandwidth-limit own"]).is_err());
    assert!(parse(Phase::TcpRequestSession, &["set-bandwidth-limit own"]).is_err());
}

#[test]
fn tcp_rules_wait_for_the_bytes_that_the_key_is_made_of() {
    let rules = parse(Phase::TcpRequestContent, &["inspect-delay 5s", "set-bandwidth-limit first"]).unwrap();
    let mut edits = Edits::default();
    let mut ctx = TestCtx::get("/");
    ctx.req_payload = Some(b"a".to_vec());
    let mut run = |ctx: &TestCtx| (rules.eval_tcp(ctx, &mut Scratch::default(), &mut edits, false), named(&edits));
    assert_eq!(run(&ctx), (TcpVerdict::NeedMoreData, vec![]));
    ctx.req_payload = Some(b"abc".to_vec());
    let (verdict, limits) = run(&ctx);
    assert_eq!((verdict, limits.len(), limits[0].0.as_str()), (TcpVerdict::Continue, 1, "first"));
}
