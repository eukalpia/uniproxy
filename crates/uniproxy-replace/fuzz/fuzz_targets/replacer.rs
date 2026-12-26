//! The replacer: however the body is cut and however little is taken at a time, it gives what one gets who
//! has the whole body and all the time; and what waits in it is shorter than a string.
#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use uniproxy_replace::{Change, Replacer, Strings};

struct Rule<'a> {
    from: &'a [u8],
    to: Option<&'a [u8]>,
    once: bool,
}

fn run(strings: &Arc<Strings>, rules: &[Rule<'_>], body: &[u8], size: usize, enough: usize) -> Vec<u8> {
    let changes = rules.iter().map(|r| Change { to: r.to.map(Arc::from), once: r.once }).collect();
    let (mut r, mut all) = (Replacer::new(strings.clone(), changes), Vec::new());
    let longest = rules.iter().map(|r| r.from.len()).max().unwrap_or(0);
    let pieces = body.chunks(size).map(|p| (p, false)).chain([(&b""[..], true)]);
    for (piece, last) in pieces {
        r.push(piece);
        loop {
            let before = all.len();
            let more = r.pull(&mut all, enough, last);
            assert!(!more || all.len() > before, "it does not get on");
            if !more {
                break;
            }
        }
        assert!(r.waiting() < longest.max(1) && (!last || r.waiting() == 0));
    }
    all
}

fn naive(rules: &[Rule<'_>], ignore_case: bool, body: &[u8]) -> Vec<u8> {
    let (mut out, mut at, mut used) = (Vec::new(), 0, vec![false; rules.len()]);
    let is_here = |rest: &[u8], from: &[u8]| rest.get(..from.len()).is_some_and(|r| if ignore_case { r.eq_ignore_ascii_case(from) } else { r == from });
    while at < body.len() {
        let Some(i) = (0..rules.len()).filter(|&i| is_here(&body[at..], rules[i].from)).max_by_key(|&i| rules[i].from.len()) else {
            out.push(body[at]);
            at += 1;
            continue;
        };
        let end = at + rules[i].from.len();
        out.extend_from_slice(rules[i].to.filter(|_| !(rules[i].once && used[i])).unwrap_or(&body[at..end]));
        used[i] = true;
        at = end;
    }
    out
}

/// Takes a string off the input: a byte with its length, and so many bytes.
fn string<'a>(input: &mut &'a [u8], most: usize) -> &'a [u8] {
    let Some((&n, rest)) = input.split_first() else { return b"" };
    let (string, rest) = rest.split_at((usize::from(n) % (most + 1)).min(rest.len()));
    *input = rest;
    string
}

fuzz_target!(|input: &[u8]| {
    let [how, size, enough, rest @ ..] = input else { return };
    let mut rest = rest;
    let ignore_case = how & 1 == 1;
    let mut rules = Vec::new();
    for bit in 0..(how >> 1) % 6 + 1 {
        let (from, to) = (string(&mut rest, 12), string(&mut rest, 9));
        // (An odd `to` that is empty stands for none.)
        rules.push(Rule { from, to: (!to.is_empty() || bit % 2 == 0).then_some(to), once: how >> (bit % 3 + 5) & 1 == 1 });
    }
    let strings: Vec<&[u8]> = rules.iter().map(|r| r.from).collect();
    let Ok(strings) = Strings::new(&strings, ignore_case) else { return };
    let strings = Arc::new(strings);
    let expected = naive(&rules, ignore_case, rest);
    for size in [usize::from(*size) + 1, 1, rest.len().max(1)] {
        let out = run(&strings, &rules, rest, size, usize::from(*enough) + 1);
        assert!(out == expected, "pieces of {size}");
    }
});
