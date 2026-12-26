//! What comes out is what one gets who has the whole body and all the time.

use std::sync::Arc;

use proptest::prelude::*;
use uniproxy_replace::{Change, Error, LONGEST, MOST_STRINGS, Replacer, Strings};

type Rule = (Vec<u8>, Option<Vec<u8>>, bool);

fn rule(from: &str, to: &str) -> Rule {
    (from.into(), Some(to.into()), false)
}

fn replacer(rules: &[Rule], ignore_case: bool) -> Replacer {
    let strings: Vec<&[u8]> = rules.iter().map(|r| r.0.as_slice()).collect();
    let changes = rules.iter().map(|(_, to, once)| Change { to: to.clone().map(Arc::from), once: *once }).collect();
    Replacer::new(Arc::new(Strings::new(&strings, ignore_case).unwrap()), changes)
}

/// `pieces` one after the other, pulled in parts of about `enough` bytes.
fn run<'a>(rules: &[Rule], ignore_case: bool, pieces: impl Iterator<Item = &'a [u8]>, enough: usize) -> Vec<u8> {
    let (mut r, mut all) = (replacer(rules, ignore_case), Vec::new());
    let longest = |of: fn(&Rule) -> usize| rules.iter().map(of).max().unwrap();
    let mut pull = |r: &mut Replacer, last: bool, most: usize| {
        loop {
            let mut out = Vec::new();
            let more = r.pull(&mut out, enough, last);
            assert!(out.len() < enough + most + longest(|r| r.1.as_ref().map_or(r.0.len(), Vec::len)) + 1, "a part of {} bytes", out.len());
            assert!(!more || !out.is_empty(), "it does not get on");
            all.extend_from_slice(&out);
            if !more {
                break;
            }
        }
    };
    for piece in pieces {
        r.push(piece);
        pull(&mut r, false, piece.len() + LONGEST);
        assert!(r.waiting() < longest(|r| r.0.len()), "{} bytes wait", r.waiting());
    }
    pull(&mut r, true, LONGEST);
    assert_eq!(r.waiting(), 0);
    all
}

/// The same, the simplest way.
fn naive(rules: &[Rule], ignore_case: bool, body: &[u8]) -> Vec<u8> {
    let (mut out, mut at, mut used) = (Vec::new(), 0, vec![false; rules.len()]);
    let is_here = |rest: &[u8], from: &[u8]| rest.get(..from.len()).is_some_and(|r| if ignore_case { r.eq_ignore_ascii_case(from) } else { r == from });
    while at < body.len() {
        let is_wanted = |i: usize| rules[i].1.is_some() && !(rules[i].2 && used[i]);
        let here = (0..rules.len()).filter(|&i| is_wanted(i) && is_here(&body[at..], &rules[i].0)).max_by_key(|&i| rules[i].0.len());
        let Some(i) = here else {
            out.push(body[at]);
            at += 1;
            continue;
        };
        let (from, to, _) = &rules[i];
        out.extend_from_slice(to.as_ref().unwrap());
        used[i] = true;
        at += from.len();
    }
    out
}

fn all_ways(rules: &[Rule], ignore_case: bool, body: &str, expected: &str) {
    for size in 1..=body.len().max(1) {
        for enough in [1, 7, 1 << 20] {
            let out = run(rules, ignore_case, body.as_bytes().chunks(size), enough);
            assert_eq!(String::from_utf8_lossy(&out), expected, "pieces of {size}, parts of {enough}");
        }
    }
}

#[test]
fn strings_are_changed_wherever_the_body_is_cut() {
    let links = [rule("http://old.test", "https://new.test"), rule("http://", "//")];
    all_ways(&links, false, "<a href=\"http://old.test/a\">http://other http://old.tes", "<a href=\"https://new.test/a\">//other //old.tes");
    all_ways(&[rule("ab", "")], false, "aababbab", "ab");
    // What was put in is not looked at again.
    all_ways(&[rule("a", "aa")], false, "aaa", "aaaaaa");
    all_ways(&[rule("a", "b"), rule("b", "a")], false, "abba", "baab");
}

#[test]
fn the_first_counts_and_then_the_longest() {
    let rules = [rule("b", "1"), rule("abcd", "2"), rule("bcde", "3"), rule("ab", "4")];
    all_ways(&rules, false, "abcde abce bcde bcd", "2e 4ce 3 1cd");
}

#[test]
fn case_matters_unless_it_is_told_not_to() {
    let rules = [rule("Http://Old", "x")];
    all_ways(&rules, false, "http://old Http://Old", "http://old x");
    all_ways(&rules, true, "http://old HTTP://OLD Http://Ol", "x x Http://Ol");
    // Only the letters of ASCII have a case here.
    all_ways(&[rule("é", "x")], true, "É é", "É x");
}

#[test]
fn once_is_once() {
    let mut rules = [rule("</head>", "<script></script></head>"), rule("a", "b")];
    rules[0].2 = true;
    all_ways(&rules, false, "a</head>a</head>a", "b<script></script></head>b</hebd>b");
    rules[1].2 = true;
    all_ways(&rules, false, "a</head>a</head>a", "b<script></script></head>a</head>a");
}

/// A string that is not to be changed any more does not keep the others from being found where it stands.
#[test]
fn what_is_spent_is_not_in_the_way() {
    let once = |from: &str, to: &str| (from.into(), Some(to.into()), true);
    let links = [once("http://old.test", "NEW"), rule("http://", "//")];
    all_ways(&links, false, "http://old.test http://old.test http://old.test http://x", "NEW //old.test //old.test //x");
    // It ends where another one begins, or has another one in it, or both.
    all_ways(&[once("abc", "1"), rule("cd", "2")], false, "abcd abcd cd", "1d ab2 2");
    all_ways(&[once("abcde", "1"), rule("bcd", "2"), once("b", "3")], false, "abcde abcde b b", "1 a2e 3 b");
    all_ways(&[("ab".into(), None, false), rule("bc", "2")], false, "abc ab", "a2 ab");
    all_ways(&[once("Ab", "1"), rule("B", "2")], true, "aB aB", "1 a2");
    all_ways(&[once("aa", "1"), once("a", "2")], false, "aaaaa", "12aa");
}

/// Each of the most and longest strings is in the way of all the others, once.
#[test]
fn many_that_are_spent_do_not_hold_up_a_body() {
    let long = |n: usize| "a".repeat(LONGEST - n);
    let mut rules: Vec<Rule> = (0..MOST_STRINGS - 1).map(|n| (long(n).into(), Some(b"-".to_vec()), true)).collect();
    rules.push(rule("b", "c"));
    let body = "a".repeat(1 << 20) + "b";
    let began = std::time::Instant::now();
    let out = run(&rules, false, body.as_bytes().chunks(16 * 1024), 16 * 1024);
    assert!(began.elapsed() < std::time::Duration::from_secs(20), "{:?}", began.elapsed());
    assert_eq!((out.iter().filter(|b| **b == b'-').count(), out.last()), (MOST_STRINGS - 1, Some(&b'c')));
}

/// What cannot be the beginning of a string is not held back.
#[test]
fn only_a_beginning_waits() {
    let mut r = replacer(&[rule("http://old", "x")], false);
    for (piece, expected, waits) in [("<p>hello</p>", "<p>hello</p>", 0), ("see h", "see ", 1), ("ttp", "", 4), ("s://", "https://", 0), ("http://ol", "", 9), ("d!", "x!", 0)] {
        r.push(piece.as_bytes());
        let mut out = Vec::new();
        assert!(!r.pull(&mut out, 1 << 20, false));
        assert_eq!((String::from_utf8(out).unwrap().as_str(), r.waiting()), (expected, waits), "after {piece:?}");
    }
}

/// A byte that becomes a kilobyte: what comes out at a time stays small.
#[test]
fn what_grows_comes_in_parts() {
    let to = vec![b'x'; 1000];
    let mut r = replacer(&[(b"a".to_vec(), Some(to), false)], false);
    r.push(&vec![b'a'; 100_000]);
    let (mut parts, mut all) = (0, 0);
    loop {
        let mut out = Vec::new();
        let more = r.pull(&mut out, 65_536, false);
        assert!(out.len() < 67_000);
        (parts, all) = (parts + 1, all + out.len());
        if !more {
            break;
        }
    }
    assert_eq!(all, 100_000_000);
    assert!(parts > 1400);
}

#[test]
fn strings_have_limits() {
    let error = |strings: &[&[u8]], ignore_case| Strings::new(strings, ignore_case).unwrap_err();
    assert_eq!(error(&[], false), Error::Count(0));
    assert_eq!(error(&[b"a", b""], false), Error::Length(1));
    assert_eq!(error(&[&vec![b'a'; LONGEST + 1]], false), Error::Length(0));
    assert_eq!(error(&[b"a", b"b", b"a"], false), Error::Twice(2));
    assert_eq!(error(&[b"a", b"A"], true), Error::Twice(1));
    assert!(Strings::new(&[b"a", b"A"], false).is_ok());
    // As many and as long as can be.
    let most: Vec<Vec<u8>> = (0..MOST_STRINGS).map(|i| [vec![b'a' + (i % 7) as u8; LONGEST - 3], format!("{i:03}").into_bytes()].concat()).collect();
    let rules: Vec<Rule> = most.iter().map(|s| (s.clone(), Some(b"!".to_vec()), false)).collect();
    let body = [&most[3][..], b" ", &most[99], &most[99][..LONGEST - 1]].concat();
    assert_eq!(run(&rules, false, body.chunks(777), 100), naive(&rules, false, &body));
    assert!(Strings::new(&vec![b"x"; MOST_STRINGS + 1], false).is_err());
}

fn rules() -> impl Strategy<Value = Vec<Rule>> {
    let from = proptest::collection::vec(prop_oneof![Just(b'a'), Just(b'b'), Just(b'A'), Just(b'c')], 1..6);
    let to = proptest::option::weighted(0.9, proptest::collection::vec(prop_oneof![Just(b'a'), Just(b'b'), Just(b'-')], 0..5));
    proptest::collection::vec((from, to, any::<bool>()), 1..6)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 3000, ..ProptestConfig::default() })]

    #[test]
    fn any_cut_gives_what_the_whole_gives(
        rules in rules(),
        ignore_case in any::<bool>(),
        body in proptest::collection::vec(prop_oneof![4 => Just(b'a'), 4 => Just(b'b'), 1 => Just(b'A'), 1 => Just(b'c'), 1 => Just(b'x')], 0..60),
        cuts in proptest::collection::vec(0usize..8, 1..20),
        enough in 1usize..20,
    ) {
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let rules: Vec<Rule> = rules.into_iter().filter(|(from, ..)| {
            let from = if ignore_case { from.to_ascii_lowercase() } else { from.clone() };
            !seen.contains(&from) && { seen.push(from); true }
        }).collect();
        let (mut pieces, mut rest) = (Vec::new(), &body[..]);
        for n in cuts.iter().cycle().take(200) {
            let (piece, more) = rest.split_at((*n).min(rest.len()));
            pieces.push(piece);
            rest = more;
        }
        pieces.push(rest);
        let expected = naive(&rules, ignore_case, &body);
        prop_assert_eq!(run(&rules, ignore_case, pieces.into_iter(), enough), expected);
    }
}

#[test]
fn texts_stand_around_the_body_and_are_not_looked_at() {
    let texts = |a: &str, b: &str| (Some(Arc::from(a.as_bytes())), Some(Arc::from(b.as_bytes())));
    let strings = Arc::new(Strings::new(&["ab", "abc"], false).unwrap());
    let changes = || vec![Change { to: Some(Arc::from(&b"x"[..])), once: false }, Change::default()];
    for piece in 1..6 {
        for (strings, changes, want) in [(strings.clone(), changes(), "<ab>-x-<ab>"), (Arc::new(Strings::none()), Vec::new(), "<ab>-ab-<ab>")] {
            let (before, after) = texts("<ab>", "<ab>");
            let mut replacer = Replacer::new(strings, changes).around(before, after);
            let mut out = Vec::new();
            for part in b"-ab-".chunks(piece) {
                replacer.push(part);
                while replacer.pull(&mut out, 1, false) {}
            }
            while replacer.pull(&mut out, 1, true) {}
            // Nothing comes twice.
            assert!(!replacer.pull(&mut out, 1, true));
            assert_eq!(String::from_utf8(out).unwrap(), want, "{piece}");
        }
    }
    // An empty body is only what is around it.
    let (before, after) = texts("a", "b");
    let mut out = Vec::new();
    Replacer::new(Arc::new(Strings::none()), Vec::new()).around(before, after).pull(&mut out, 1, true);
    assert_eq!(out, b"ab");
}
