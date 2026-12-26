use std::net::IpAddr;

use proptest::prelude::*;

use super::*;
use crate::pattern::{IntOp, Method, PatternSetBuilder};
use crate::sample::Sample;

const TEXT: Way = Way { method: Method::Str, icase: false, op: None };

fn list(text: &str) -> List {
    List::load("t", Columns::KeyAndValue, text.as_bytes()).unwrap()
}

fn value(l: &List, way: usize, probe: Probe<'_>) -> Option<String> {
    l.find(way, probe, |e| String::from_utf8_lossy(&e.value).into_owned())
}

fn keys(l: &List, version: Option<u32>) -> Vec<String> {
    let (entries, rest) = l.page(version, 0, usize::MAX).unwrap();
    assert_eq!(rest, None);
    entries.iter().map(|(_, e)| String::from_utf8_lossy(&e.key).into_owned()).collect()
}

#[test]
fn files_have_comments_blanks_and_values_with_blanks() {
    let text = "# a comment\n\n  key1 \t value one \r\nkey2\n\t# no comment\nkey1 second\n";
    let l = list(text);
    let w = l.way(TEXT).unwrap();
    assert_eq!(value(&l, w, Probe::Text(b"key1")).as_deref(), Some("value one"));
    assert_eq!(value(&l, w, Probe::Text(b"key2")).as_deref(), Some(""));
    assert_eq!(keys(&l, None), ["key1", "key2", "#", "key1"]);
    let l = List::load("t", Columns::Key, text.as_bytes()).unwrap();
    assert_eq!(keys(&l, None), ["key1 \t value one", "key2", "# no comment", "key1 second"]);
}

/// The oldest of equal keys counts, and the next one after it is gone; all of them are changed.
#[test]
fn a_key_may_be_there_twice() {
    let l = list("a 1\na 2\nb 3\n");
    let w = l.way(TEXT).unwrap();
    let first = l.page(None, 0, 1).unwrap().0[0].0;
    assert!(l.remove(Change::Id(first)));
    assert!(!l.remove(Change::Id(first)));
    assert_eq!(value(&l, w, Probe::Text(b"a")).as_deref(), Some("2"));
    // The slot is used again, and the new entry has another number.
    l.add(None, [(&b"a"[..], &b"4"[..])]).unwrap();
    assert!(!l.set(Change::Id(first), b"x"));
    assert_eq!(value(&l, w, Probe::Text(b"a")).as_deref(), Some("2"));
    assert!(l.set(Change::Key(b"a"), b"5"));
    assert!(l.remove(Change::Key(b"b")) && !l.remove(Change::Key(b"b")));
    assert_eq!(l.len(), 2);
    assert!(l.remove(Change::Key(b"a")));
    assert_eq!((value(&l, w, Probe::Text(b"a")), l.len()), (None, 0));
}

#[test]
fn the_most_specific_network_wins() {
    let l = list("10.0.0.0/8 a\n10.1.0.0/16 b\n10.1.2.3 c\n0.0.0.0/0 d\n::/0 e\n2001:db8::/32 f\n");
    let w = l.way(Way { method: Method::Ip, ..TEXT }).unwrap();
    for (ip, want) in [
        ("10.9.9.9", "a"),
        ("10.1.9.9", "b"),
        ("10.1.2.3", "c"),
        ("::ffff:10.1.2.3", "c"),
        ("192.0.2.1", "d"),
        ("2001:db8::1", "f"),
        ("2001:db9::1", "e"),
    ] {
        assert_eq!(value(&l, w, Probe::Ip(ip.parse().unwrap())).as_deref(), Some(want), "{ip}");
    }
    l.remove(Change::Key(b"10.1.2.3"));
    assert_eq!(value(&l, w, Probe::Ip("10.1.2.3".parse().unwrap())).as_deref(), Some("b"));
}

#[test]
fn six_to_four_and_loopback_v6_respect_actual_specificity() {
    let l = list("10.0.0.0/8 v4_8\n10.1.2.3/32 v4_32\n0.0.0.0/0 v4_all\n::/0 v6_all\n2002:0a01:0204::/48 v6_48\n2002:0a01:0203:0001::/64 v6_64\n");
    let w = l.way(Way { method: Method::Ip, ..TEXT }).unwrap();
    // 2002:0a01:0204::/48 is more specific than 10.0.0.0/8 (only 16+8=24 bits of the 6to4 prefix).
    assert_eq!(value(&l, w, Probe::Ip("2002:0a01:0204::1".parse().unwrap())).as_deref(), Some("v6_48"));
    // 2002:0a01:0203:1::/64 is more specific than 10.1.2.3/32 (16+32=48 bits of the 6to4 prefix).
    assert_eq!(value(&l, w, Probe::Ip("2002:0a01:0203:0001::1".parse().unwrap())).as_deref(), Some("v6_64"));
    // ::1 is IPv6 loopback, not IPv4 0.0.0.1, so it matches ::/0 rather than 0.0.0.0/0.
    assert_eq!(value(&l, w, Probe::Ip("::1".parse().unwrap())).as_deref(), Some("v6_all"));
}

/// A key that is wrong for one of the ways changes nothing.
#[test]
fn a_key_has_to_suit_every_use_of_the_list() {
    let l = list("10.0.0.1 a\n");
    l.way(TEXT).unwrap();
    l.way(Way { method: Method::Ip, ..TEXT }).unwrap();
    assert!(l.way(Way { method: Method::Int, ..TEXT }).unwrap_err().contains("10.0.0.1"));
    assert!(l.add(None, [(&b"nonsense"[..], &b""[..])]).is_err());
    assert!(l.set_by_rule(b"\xff\n", b"x").is_err());
    assert_eq!(l.len(), 1);
}

#[test]
fn a_version_comes_into_force_at_one_stroke() {
    let l = list("a 1\nb 2\n");
    let w = l.way(Way { method: Method::Reg, ..TEXT }).unwrap();
    let (old, v) = (l.prepare().unwrap(), l.prepare().unwrap());
    l.add(Some(v), [(&b"^c"[..], &b"3"[..]), (&b"^d"[..], &b"4"[..])]).unwrap();
    l.add(Some(old), [(&b"^x"[..], &b"5"[..])]).unwrap();
    assert_eq!(value(&l, w, Probe::Text(b"c")), None);
    assert_eq!(keys(&l, Some(v)), ["^c", "^d"]);
    assert_eq!(l.versions(), (0, 2));
    l.commit(v).unwrap();
    assert_eq!(value(&l, w, Probe::Text(b"dd")).as_deref(), Some("4"));
    assert_eq!(value(&l, w, Probe::Text(b"a")), None);
    assert_eq!(keys(&l, None), ["^c", "^d"]);
    assert_eq!((l.versions(), keys(&l, Some(v)).len()), ((v, v), 2));
    // The older one is gone with it.
    assert!(l.page(Some(old), 0, 1).is_none());
    assert!(l.commit(old).is_err() && l.commit(v).is_err() && l.clear(Some(old)).is_err());
    assert_eq!((0..9).filter(|_| l.prepare().is_ok()).count(), 8);
}

/// Expressions may begin to use a list while it is changed.
#[test]
fn a_way_that_comes_later_finds_every_entry() {
    let l = Arc::new(list("10.0.0.1 first\n"));
    let version = l.prepare().unwrap();
    l.add(Some(version), [(&b"10.0.0.2"[..], &b"next"[..])]).unwrap();
    let networks = Way { method: Method::Ip, ..TEXT };
    let w = l.way(networks).unwrap();
    let ip = |last: u8| Probe::Ip(IpAddr::from([10, 0, 0, last]));
    assert_eq!(value(&l, w, ip(1)).as_deref(), Some("first"));
    l.commit(version).unwrap();
    assert_eq!((value(&l, w, ip(1)), value(&l, w, ip(2)).as_deref()), (None, Some("next")));
    // A version that has something else in it, which is no pattern for the way: nothing has changed then.
    let version = l.prepare().unwrap();
    assert!(l.add(Some(version), [(&b"x"[..], &b""[..])]).is_err());
    l.clear(None).unwrap();
    let texts = [TEXT, Way { method: Method::Beg, ..TEXT }, Way { method: Method::End, ..TEXT }, Way { method: Method::Sub, ..TEXT }];
    let adds = {
        let l = l.clone();
        std::thread::spawn(move || {
            for i in 0..2000u32 {
                let key = IpAddr::from(i.to_be_bytes()).to_string();
                l.add(None, [(key.as_bytes(), &b"v"[..])]).unwrap();
            }
        })
    };
    let ways: Vec<usize> = texts
        .into_iter()
        .map(|way| {
            std::thread::sleep(std::time::Duration::from_millis(1));
            l.way(way).unwrap()
        })
        .collect();
    adds.join().unwrap();
    for i in 0..2000u32 {
        let key = IpAddr::from(i.to_be_bytes()).to_string();
        for way in &ways {
            assert!(l.contains(*way, Probe::Text(key.as_bytes())), "{key}, way {way}");
        }
    }
}

#[test]
fn a_name_is_one_list() {
    let lists = Lists::default();
    let a = lists.open("virt@a", None, Columns::Key, false).unwrap();
    let same = lists.open("virt@a", None, Columns::Key, false).unwrap();
    assert!(Arc::ptr_eq(&a, &same) && Arc::ptr_eq(&a, &lists.get("#0").unwrap()));
    assert!(lists.open("virt@a", None, Columns::KeyAndValue, false).unwrap_err().contains("without values"));
    let missing = lists.open("opt@/nonexistent/list", None, Columns::KeyAndValue, false).unwrap();
    assert!(missing.is_empty() && Arc::ptr_eq(&missing, &lists.get("/nonexistent/list").unwrap()));
    assert!(lists.open("/nonexistent/other", None, Columns::Key, false).is_err());
    assert!(lists.open("file@virt@a", Some(Path::new("/nonexistent")), Columns::KeyAndValue, false).is_err());
    assert!(lists.get("#7").is_none() && lists.get("#x").is_none());
    assert_eq!(lists.all().len(), 2);
}

/// `page` gives every entry once, also when the list changes in between.
#[test]
fn a_long_list_is_shown_in_parts() {
    let l = list("");
    let names: Vec<String> = (0..1000).map(|i| format!("k{i}")).collect();
    l.add(None, names.iter().map(|n| (n.as_bytes(), &b""[..]))).unwrap();
    let (mut seen, mut from) = (Vec::new(), Some(0));
    while let Some(at) = from {
        let (part, next) = l.page(None, at, 64).unwrap();
        assert!(part.len() <= 64);
        seen.extend(part.iter().map(|(_, e)| String::from_utf8_lossy(&e.key).into_owned()));
        l.remove(Change::Key(b"k999"));
        l.remove(Change::Key(b"k0"));
        from = next;
    }
    assert_eq!(seen, names[..999]);
}

const METHODS: [Method; 10] = [
    Method::Str, Method::Beg, Method::End, Method::Sub, Method::Dir, Method::Dom, Method::Reg, Method::Int, Method::Len, Method::Ip,
];

fn key() -> impl Strategy<Value = String> {
    prop_oneof![
        "[aAb/.]{0,4}",
        "[0-3]{1,2}",
        "[0-2]:[2-4]",
        (0u8..3, 0u8..3, prop_oneof![Just(8), Just(16), Just(31), Just(32), Just(0)]).prop_map(|(a, b, p)| format!("{a}.{b}.0.1/{p}")),
        prop_oneof![Just("::1"), Just("::/0"), Just("::1.0.0.1"), Just("::ffff:0:0/96")].prop_map(String::from),
    ]
}

/// What a single pattern matches is known from ACL lines without lists.
fn matches_alone(way: Way, key: &str, sample: &Sample<'_>) -> bool {
    let mut b = PatternSetBuilder::new(way.method);
    b.push(key, way.icase, way.op).unwrap();
    b.build().unwrap().matches(sample.clone())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 4 } else { 1500 }))]

    /// Whatever has been done to a list, it matches as its entries do one by one, and gives the
    /// entry that the documentation says.
    #[test]
    fn a_changed_list_matches_like_its_entries(
        method in 0..METHODS.len(),
        icase: bool,
        steps in prop::collection::vec((0u8..4, key()), 1..24),
        text in "[aAb/.]{0,7}",
        number in 0i64..5,
        ip in prop_oneof![
            (0u8..3, 0u8..3).prop_map(|(a, b)| IpAddr::from([a, b, 0, 1])),
            Just("::1".parse().unwrap()),
            Just("::ffff:1.0.0.1".parse().unwrap()),
        ],
    ) {
        let method = METHODS[method];
        let way = Way { method, icase, op: (method == Method::Len && icase).then_some(IntOp::Ge) };
        let l = list("");
        let w = l.way(way).unwrap();
        // The model: entries in the order of their age.
        let mut model: Vec<(String, usize)> = Vec::new();
        for (i, (what, key)) in steps.iter().enumerate() {
            let suits = way.parse(key.as_bytes()).is_ok();
            let v = i.to_string();
            match what {
                0 => {
                    prop_assert_eq!(l.remove(Change::Key(key.as_bytes())), model.iter().any(|(k, _)| k == key));
                    model.retain(|(k, _)| k != key);
                }
                1 => {
                    prop_assert_eq!(l.set_by_rule(key.as_bytes(), v.as_bytes()).is_ok(), suits);
                    if model.iter().any(|(k, _)| k == key) {
                        model.iter_mut().filter(|(k, _)| k == key).for_each(|e| e.1 = i);
                    } else if suits {
                        model.push((key.clone(), i));
                    }
                }
                _ => {
                    prop_assert_eq!(l.add(None, [(key.as_bytes(), v.as_bytes())]).is_ok(), suits);
                    if suits {
                        model.push((key.clone(), i));
                    }
                }
            }
        }
        prop_assert_eq!(l.len(), model.len());
        let sample = match method {
            Method::Int => Sample::Int(number),
            Method::Ip => Sample::Ip(ip),
            _ => Sample::Str(text.as_bytes().into()),
        };
        let hits = model.iter().filter(|(k, _)| matches_alone(way, k, &sample));
        // `max_by_key` gives the last of equals, so the oldest entry has to come last.
        let specific = |k: &str| match method {
            Method::Beg | Method::End => k.len(),
            Method::Ip => match k.split_once('/') {
                Some((a, p)) => p.parse::<usize>().unwrap() + if a.contains(':') { 0 } else { 96 },
                None => 128,
            },
            _ => 0,
        };
        let want = hits.rev().max_by_key(|(k, _)| specific(k)).map(|(_, v)| v.to_string());
        let got = crate::pattern::probe(method, sample, |p| value(&l, w, p)).flatten();
        prop_assert_eq!(got, want);
    }
}

/// A rule that adds what a client sends must not fill the memory: an entry is bounded in size, the
/// entries of rules in bytes, and the regular expressions of rules in number (each one is tried in
/// turn once the list is changed at run time).
#[test]
fn what_a_rule_adds_is_bounded() {
    let l = list("");
    let w = l.way(TEXT).unwrap();
    let big = vec![b'x'; super::list::MAX_ENTRY_BYTES + 1];
    assert!(l.add_by_rule(&big).is_err());
    assert!(l.set_by_rule(b"k", &big).is_err());
    assert_eq!(value(&l, w, Probe::Text(b"k")), None);
    let fits = vec![b'x'; super::list::MAX_ENTRY_BYTES];
    l.add_by_rule(&fits).expect("an entry at the limit");
    assert!(keys(&l, None).len() == 1);
}

/// What is in the file is the operator's: however much that is, a rule can add something.
#[test]
fn what_is_loaded_does_not_count_against_the_rules() {
    let text: String = (0..super::list::MAX_REGEXES_BY_RULES + 10).map(|i| format!("^f{i}$\n")).collect();
    let l = List::load("t", Columns::Key, text.as_bytes()).unwrap();
    l.way(Way { method: Method::Reg, icase: false, op: None }).unwrap();
    l.add_by_rule(b"^r$").unwrap();
}

#[test]
fn a_rule_adds_no_more_bytes_than_its_budget() {
    let l = list("");
    let text = vec![b'y'; super::list::MAX_ENTRY_BYTES];
    let mut added = 0usize;
    for i in 0..(super::list::MAX_BYTES_BY_RULES / super::list::MAX_ENTRY_BYTES + 8) {
        let mut key = text.clone();
        key[..8].copy_from_slice(format!("{i:08}").as_bytes());
        if l.add_by_rule(&key).is_ok() {
            added += 1;
        }
    }
    assert!(added * super::list::MAX_ENTRY_BYTES <= super::list::MAX_BYTES_BY_RULES, "{added}");
    assert!(added > 0);
}

#[test]
fn a_rule_adds_no_more_regular_expressions_than_its_limit() {
    let l = List::load("t", Columns::Key, b"").unwrap();
    let re = Way { method: Method::Reg, icase: false, op: None };
    let _ = l.way(re).unwrap();
    let mut added = 0usize;
    for i in 0..super::list::MAX_REGEXES_BY_RULES + 10 {
        if l.add_by_rule(format!("^r{i}$").as_bytes()).is_ok() {
            added += 1;
        }
    }
    assert_eq!(added, super::list::MAX_REGEXES_BY_RULES);
}

#[test]
fn set_by_rule_enforces_the_byte_budget_across_duplicate_keys_and_allows_shrinking() {
    // Many entries with one key: setting a large value updates all of them and must not blow past
    // MAX_BYTES_BY_RULES.
    let copies = super::list::MAX_BYTES_BY_RULES / super::list::MAX_ENTRY_BYTES + 4;
    let text = "dup\n".repeat(copies);
    let l = list(&text);
    let big = vec![b'x'; super::list::MAX_ENTRY_BYTES];
    assert!(l.set_by_rule(b"dup", &big).is_err());

    // At the byte budget, shrinking an existing entry's value must still succeed.
    let l = list("");
    let val = vec![b'a'; super::list::MAX_ENTRY_BYTES];
    for i in 0..(super::list::MAX_BYTES_BY_RULES / super::list::MAX_ENTRY_BYTES) {
        let mut key = vec![b'k'; 8];
        key.copy_from_slice(format!("{i:08}").as_bytes());
        let _ = l.set_by_rule(&key, &val);
    }
    assert!(l.set_by_rule(b"00000000", b"s").is_ok());
}
