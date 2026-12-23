//! Implicit sample casts (configuration.txt 7.3).

use std::borrow::Cow;
use std::net::IpAddr;

use uniproxy_acl::cast::{cast, castable, str_to_int};
use uniproxy_acl::sample::{Kind, Sample};

fn s(text: &'static str) -> Sample<'static> {
    Sample::Str(Cow::Borrowed(text.as_bytes()))
}

#[test]
fn str_to_int_follows_the_documented_rules() {
    // Digits up to the first non-digit, after an optional leading sign.
    assert_eq!(str_to_int(b"12abc"), Some(12));
    assert_eq!(str_to_int(b"+7"), Some(7));
    assert_eq!(str_to_int(b"-42"), Some(-42));
    // No digits: zero, but an empty string fails.
    assert_eq!(str_to_int(b"abc"), Some(0));
    assert_eq!(str_to_int(b"-"), Some(0));
    assert_eq!(str_to_int(b" 5"), Some(0), "a leading space is a non-digit");
    assert_eq!(str_to_int(b""), None);
    // Out of range values are bound to the extremes.
    assert_eq!(str_to_int(b"99999999999999999999999"), Some(i64::MAX));
    assert_eq!(str_to_int(b"-99999999999999999999999"), Some(i64::MIN));
}

#[test]
fn casts_table() {
    let v4: IpAddr = "10.0.0.1".parse().unwrap();
    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    let cases: Vec<(Sample<'static>, Kind, Option<Sample<'static>>)> = vec![
        (Sample::Bool(true), Kind::Int, Some(Sample::Int(1))),
        (Sample::Bool(false), Kind::Int, Some(Sample::Int(0))),
        (Sample::Int(0), Kind::Bool, Some(Sample::Bool(false))),
        (Sample::Int(-3), Kind::Bool, Some(Sample::Bool(true))),
        (Sample::Int(120), Kind::Str, Some(s("120"))),
        (s("0"), Kind::Bool, Some(Sample::Bool(false))),
        (s("abc"), Kind::Bool, Some(Sample::Bool(false))),
        (s("17"), Kind::Int, Some(Sample::Int(17))),
        (s(""), Kind::Int, None),
        (Sample::Ip(v4), Kind::Int, Some(Sample::Int(0x0a00_0001))),
        (Sample::Ip(v6), Kind::Int, None),
        (Sample::Ip(v4), Kind::Str, Some(s("10.0.0.1"))),
        (s("192.0.2.7"), Kind::Ip, Some(Sample::Ip("192.0.2.7".parse().unwrap()))),
        (s("not-an-ip"), Kind::Ip, None),
        (Sample::Int(0x0a00_0001), Kind::Ip, Some(Sample::Ip(v4))),
        (Sample::Int(258), Kind::Bin, Some(Sample::Bin(Cow::Borrowed(&[0, 0, 0, 0, 0, 0, 1, 2])))),
        (Sample::Bool(true), Kind::Bin, Some(Sample::Bin(Cow::Borrowed(&[0, 0, 0, 0, 0, 0, 0, 1])))),
        (Sample::Ip(v4), Kind::Bin, Some(Sample::Bin(Cow::Borrowed(&[10, 0, 0, 1])))),
        (Sample::Bin(Cow::Borrowed(b"ab\0cd")), Kind::Str, Some(s("ab"))),
        (Sample::Bin(Cow::Borrowed(b"ab")), Kind::Int, None),
        (Sample::Bin(Cow::Borrowed(b"ab")), Kind::Bool, None),
        (Sample::Bin(Cow::Borrowed(b"ab")), Kind::Ip, None),
        (s("ab"), Kind::Bin, Some(Sample::Bin(Cow::Borrowed(b"ab")))),
    ];
    for (input, to, expected) in cases {
        let got = cast(input.clone(), to);
        assert_eq!(got, expected, "cast {input:?} to {to:?}");
    }
}

#[test]
fn identity_cast_is_free() {
    let borrowed = Sample::Str(Cow::Borrowed(b"x"));
    let out = cast(borrowed.clone(), Kind::Str).expect("identity");
    assert_eq!(out, borrowed);
    assert!(matches!(out, Sample::Str(Cow::Borrowed(_))), "no copy for identity casts");
}

/// `castable` says of the types what `cast` does with a value that is good for every one of them.
#[test]
fn castable_agrees_with_cast() {
    let samples = [
        Sample::Bool(true),
        Sample::Int(1),
        Sample::Ip("10.0.0.1".parse().unwrap()),
        Sample::Str(b"10.0.0.1".into()),
        Sample::Bin(b"10.0.0.1".into()),
    ];
    for from in &samples {
        for to in &samples {
            let (from, to) = (from.clone(), to.kind());
            assert_eq!(castable(from.kind(), to), cast(from.clone(), to).is_some(), "{from:?} -> {to:?}");
        }
    }
}
