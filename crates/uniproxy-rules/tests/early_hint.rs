//! `early-hint`: fields of the 103 responses, one response per run of consecutive rules.

use crate::common;

use common::*;
use uniproxy_rules::{Phase, Verdict};

fn hints(edits: &uniproxy_rules::Edits) -> Vec<Vec<(String, String)>> {
    edits
        .early_hints()
        .iter()
        .map(|group| {
            group
                .iter()
                .map(|(n, v)| (String::from_utf8_lossy(n).into_owned(), String::from_utf8_lossy(v).into_owned()))
                .collect()
        })
        .collect()
}

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())).collect()
}

#[test]
fn consecutive_hints_share_one_103() {
    let rs = parse(Phase::Request, &["early-hint Link \"</a.css>; rel=preload\"", "early-hint Link </b.js>"]).expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(v, Verdict::Continue);
    assert_eq!(hints(&edits), vec![pairs(&[("Link", "</a.css>; rel=preload"), ("Link", "</b.js>")])]);
}

#[test]
fn any_other_rule_that_runs_starts_the_next_103() {
    let rs = parse(
        Phase::Request,
        &["early-hint Link </a>", "set-header X-Mid 1", "early-hint Link </b>", "early-hint Link </c>"],
    )
    .expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(hints(&edits), vec![pairs(&[("Link", "</a>")]), pairs(&[("Link", "</b>"), ("Link", "</c>")])]);
}

#[test]
fn a_rule_whose_condition_is_false_does_not_end_the_103() {
    let rs = parse(
        Phase::Request,
        &["early-hint Link </a>", "set-header X-No 1 if { path /nope }", "early-hint Link </b>"],
    )
    .expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(hints(&edits), vec![pairs(&[("Link", "</a>"), ("Link", "</b>")])]);
}

#[test]
fn the_value_is_a_format_and_control_bytes_are_escaped() {
    let ctx = request().header("X-Evil", "a\r\nSet-Cookie: x");
    let rs = parse(Phase::Request, &["early-hint Link \"</p%[path]>; rel=preload %[req.hdr(x-evil)]\""]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    let got = hints(&edits);
    assert_eq!(got, vec![pairs(&[("Link", "</p/a/b>; rel=preload a%0D%0ASet-Cookie: x")])]);
}

#[test]
fn a_request_without_hints_has_none() {
    let rs = parse(Phase::Request, &["set-header X-A 1"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert!(edits.early_hints().is_empty());
}

#[test]
fn early_hint_takes_a_name_and_a_format_and_is_a_request_action() {
    parse_ok(Phase::Request, "early-hint Link </a.css>");
    parse_ok(Phase::Request, "early-hint Link \"</a.css>; rel=preload\"");
    let e = parse_err(Phase::Request, "early-hint Link");
    assert_eq!(e.message, "'early-hint' needs a <fmt> argument");
    let e = parse_err(Phase::Request, "early-hint \"Bad Name\" x");
    assert!(e.message.contains("invalid header name"), "{}", e.message);
    let e = parse_err(Phase::Request, "early-hint Link x extra");
    assert_eq!(e.message, "unexpected argument 'extra'");
    let e = parse_err(Phase::Response, "early-hint Link x");
    assert!(e.message.contains("not valid"), "{}", e.message);
}
