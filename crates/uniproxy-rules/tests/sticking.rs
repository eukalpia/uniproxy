//! `stick:` lines of a route: what they parse to, and what is refused at load time.

use uniproxy_acl::cond::AclSet;
use uniproxy_rules::{Pos, StickKind, parse_sticks};

fn pos(line: u32) -> Pos {
    Pos { file: "t.yaml".into(), line }
}

/// Kind, table and whether the rule has a condition.
type Parsed = (StickKind, Option<String>, bool);

fn parse(lines: &[&str]) -> Result<Vec<Parsed>, Vec<String>> {
    let set: Vec<(&str, Pos)> = lines.iter().enumerate().map(|(i, l)| (*l, pos(i as u32 + 1))).collect();
    let acls = AclSet::new().with_tables(["t".to_string(), "u".to_string()]);
    match parse_sticks(&set, &acls) {
        Ok(rules) => Ok(rules.iter().map(|r| (r.kind, r.table.clone(), r.condition.is_some())).collect()),
        Err(es) => Err(es.iter().map(|e| e.message.clone()).collect()),
    }
}

#[test]
fn on_is_a_match_and_a_store_request() {
    let rules = parse(&["on src table t"]).unwrap();
    assert_eq!(rules, vec![(StickKind::Match, Some("t".into()), false), (StickKind::StoreRequest, Some("t".into()), false)]);
}

#[test]
fn match_with_a_condition_keeps_it() {
    let rules = parse(&["match req.cook(SID) table t if { path_beg /app }", "store-response res.cook(SID) table t"]).unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0], (StickKind::Match, Some("t".into()), true));
    assert_eq!(rules[1], (StickKind::StoreResponse, Some("t".into()), false));
}

#[test]
fn a_table_may_be_left_out() {
    let rules = parse(&["store-request src"]).unwrap();
    assert_eq!(rules, vec![(StickKind::StoreRequest, None, false)]);
}

#[test]
fn a_response_fetch_is_refused_before_the_response() {
    for line in ["match res.cook(SID) table t", "store-request status table t", "on res.hdr(x) table t", "match scook(SID) table t", "on set-cookie(SID),lower"] {
        let e = parse(&[line]).unwrap_err();
        assert!(e[0].contains("response"), "{line}: {e:?}");
    }
}

#[test]
fn a_response_fetch_is_allowed_in_store_response() {
    assert!(parse(&["store-response status table t"]).is_ok());
}

#[test]
fn unknown_actions_and_bad_arguments_are_refused() {
    assert!(parse(&["keep src table t"]).is_err());
    assert!(parse(&["match"]).is_err());
    assert!(parse(&["match src table"]).is_err());
    assert!(parse(&["match src table t extra"]).is_err());
    assert!(parse(&["match src table t if"]).is_err());
}

#[test]
fn every_bad_line_is_reported() {
    let e = parse(&["keep src", "match nope("]).unwrap_err();
    assert!(e.len() >= 2, "{e:?}");
}
