//! Shared helpers for the rule tests.

#![allow(dead_code)]

pub mod log;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::{Edits, Phase, Pos, RuleError, RuleSet, Verdict};

pub fn pos(line: u32) -> Pos {
    Pos {
        file: "test.cfg".to_owned(),
        line,
    }
}

/// Parses `lines` as rules of `phase`, numbering them from line 1.
pub fn parse(phase: Phase, lines: &[&str]) -> Result<RuleSet, Vec<RuleError>> {
    let acls = AclSet::new();
    let items: Vec<(&str, Pos)> = lines
        .iter()
        .enumerate()
        .map(|(i, l)| (*l, pos(i as u32 + 1)))
        .collect();
    RuleSet::parse(&items, &acls, phase)
}

/// Parses one line that must be valid.
pub fn parse_ok(phase: Phase, line: &str) -> RuleSet {
    match parse(phase, &[line]) {
        Ok(rs) => rs,
        Err(errs) => panic!("'{line}' should parse, got {errs:?}"),
    }
}

/// Parses one line that must fail with exactly one error, and returns it.
pub fn parse_err(phase: Phase, line: &str) -> RuleError {
    match parse(phase, &[line]) {
        Ok(_) => panic!("'{line}' should not parse"),
        Err(mut errs) => {
            assert_eq!(
                errs.len(),
                1,
                "one error expected for '{line}', got {errs:?}"
            );
            errs.remove(0)
        }
    }
}

/// Evaluates `rs` against `ctx` with fresh edits.
pub fn run(rs: &RuleSet, ctx: &TestCtx) -> (Verdict, Edits) {
    let mut scratch = Scratch::default();
    let mut edits = Edits::default();
    let verdict = rs.eval(ctx, &mut scratch, &mut edits);
    (verdict, edits)
}

/// A typical request: GET /a/b?x=1 from 192.0.2.1 to a host named example.com.
pub fn request() -> TestCtx {
    TestCtx::get("/a/b?x=1")
        .header("Host", "example.com")
        .header("User-Agent", "t/1")
}

pub fn respond_status(v: &Verdict) -> u16 {
    match v {
        Verdict::Respond(r) => r.status,
        Verdict::Continue => panic!("expected a response, got Continue"),
    }
}
