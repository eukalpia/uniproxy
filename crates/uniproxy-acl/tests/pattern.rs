//! Matching methods and flags (configuration.txt 7.1.1 - 7.1.6, flags of 7.2).

use std::borrow::Cow;
use std::net::IpAddr;

use uniproxy_acl::pattern::{IpPat, Method, PatternSetBuilder, parse_int_pattern, IntOp};
use uniproxy_acl::sample::{Kind, Sample};

fn s(text: &str) -> Sample<'_> {
    Sample::Str(Cow::Borrowed(text.as_bytes()))
}

fn build(method: Method, icase: bool, pats: &[&str]) -> uniproxy_acl::pattern::PatternSet {
    let mut b = PatternSetBuilder::new(method);
    for p in pats {
        b.push(p, icase, None).expect("pattern");
    }
    b.build().expect("build")
}

fn check(method: Method, icase: bool, pats: &[&str], text: &str, expected: bool) {
    let set = build(method, icase, pats);
    assert_eq!(
        set.matches(s(text)),
        expected,
        "{method:?} icase={icase} patterns={pats:?} sample={text:?}"
    );
}

#[test]
fn exact_string_match_and_case_flag() {
    check(Method::Str, false, &["foo"], "foo", true);
    check(Method::Str, false, &["foo"], "foobar", false);
    check(Method::Str, false, &["foo"], "FOO", false);
    check(Method::Str, true, &["foo"], "FOO", true);
    check(Method::Str, true, &["foo"], "fo", false);
    // Flags apply per pattern: a case-sensitive pattern still needs its case.
    let mut b = PatternSetBuilder::new(Method::Str);
    b.push("Bar", false, None).unwrap();
    b.push("foo", true, None).unwrap();
    let set = b.build().unwrap();
    assert!(set.matches(s("Bar")));
    assert!(set.matches(s("FoO")));
    assert!(!set.matches(s("bar")));
}

#[test]
fn prefix_match_from_the_doc_examples() {
    // "acl url_static path_beg /static /images /img /css"
    let pats = ["/static", "/images", "/img", "/css"];
    check(Method::Beg, false, &pats, "/images/logo.png", true);
    check(Method::Beg, false, &pats, "/img", true);
    check(Method::Beg, false, &pats, "/imgs", true);
    check(Method::Beg, false, &pats, "/api/v1", false);
    check(Method::Beg, false, &pats, "x/static", false);
    check(Method::Beg, false, &pats, "/STATIC", false);
    check(Method::Beg, true, &pats, "/STATIC", true);
}

#[test]
fn suffix_match_from_the_doc_examples() {
    // "acl url_static path_end .gif .png .jpg .css .js"
    let pats = [".gif", ".png", ".jpg", ".css", ".js"];
    check(Method::End, false, &pats, "/logo.png", true);
    check(Method::End, false, &pats, "/logo.PNG", false);
    check(Method::End, false, &pats, "/logo.pngx", false);
    check(Method::End, true, &pats, "/logo.PNG", true);
}

#[test]
fn substring_match() {
    check(Method::Sub, false, &["<script>"], "a<script>b", true);
    check(Method::Sub, false, &["<script>"], "a<SCRIPT>b", false);
    check(Method::Sub, true, &["<script>"], "a<SCRIPT>b", true);
    check(Method::Sub, false, &["zz", "tag"], "a tag b", true);
}

#[test]
fn subdir_match_from_the_doc_examples() {
    let pats = ["/images", "/images/png", "images/png", "/png/logo", "logo/32x32.png", "32x32.png"];
    let sample = "/images/png/logo/32x32.png";
    for p in pats {
        check(Method::Dir, false, &[p], sample, true);
    }
    // Only a whole slash-delimited portion matches.
    check(Method::Dir, false, &["32x32"], sample, false);
    check(Method::Dir, false, &["/ima"], sample, false);
    check(Method::Dir, false, &["/images"], "/images", true);
    check(Method::Dir, true, &["/IMAGES/PNG"], sample, true);
}

#[test]
fn domain_match_from_the_doc_examples() {
    let sample = "http://www1.dc-eu.example.com:80/blah";
    for p in [
        "http", "www1", ".www1", "dc-eu", "example", "com", "80", "dc-eu.example", "blah", ":www1:",
    ] {
        check(Method::Dom, false, &[p], sample, true);
    }
    // The doc also lists "dc-eu.example:80" as matching, but that text does not occur in its
    // sample ("dc-eu.example.com:80"), so it is left out here.
    check(Method::Dom, false, &["dc-eu.example:80"], sample, false);
    check(Method::Dom, false, &["eu"], sample, false);
    check(Method::Dom, false, &["dc"], sample, false);
}

#[test]
fn regex_match_and_case_flag() {
    check(Method::Reg, false, &["^[a-z]+$"], "abc", true);
    check(Method::Reg, false, &["^[a-z]+$"], "ABC", false);
    check(Method::Reg, true, &["^[a-z]+$"], "ABC", true);
    check(Method::Reg, false, &["<script>"], "x<script>", true);
    check(Method::Reg, false, &["a.c", "x+y"], "xxy", true);
    assert!(PatternSetBuilder::new(Method::Reg).push("(unclosed", false, None).is_err());
}

/// The regex engine must not backtrack: `(a+)+$` on a long run of `a` followed by `!` is the
/// classic exponential case for backtracking engines. This only checks correctness; timing is
/// checked in `redos_is_linear` below.
#[test]
fn catastrophic_pattern_is_correct() {
    let text = format!("{}!", "a".repeat(30));
    check(Method::Reg, false, &["(a+)+$"], &text, false);
    check(Method::Reg, false, &["(a+)+$"], &"a".repeat(30), true);
}

#[test]
fn redos_is_linear() {
    let text = format!("{}!", "a".repeat(10 * 1024));
    let set = build(Method::Reg, false, &["(a+)+$"]);
    let start = std::time::Instant::now();
    let matched = set.matches(Sample::Str(Cow::Borrowed(text.as_bytes())));
    let elapsed = start.elapsed();
    assert!(!matched);
    // Release builds take well under 10 ms. Debug builds of the regex crate are slower, so the
    // hard bound is applied only with optimizations on.
    if !cfg!(debug_assertions) {
        assert!(elapsed.as_millis() < 10, "took {elapsed:?}");
    }
    eprintln!("redos 10KB elapsed: {elapsed:?}");
}

#[test]
fn binary_match_is_hex() {
    let mut b = PatternSetBuilder::new(Method::Bin);
    b.push("48656c6c6f0a", false, None).unwrap();
    let set = b.build().unwrap();
    let hello = Sample::Bin(Cow::Borrowed(b"Hello\n"));
    assert!(set.matches(hello));
    assert!(!set.matches(Sample::Bin(Cow::Borrowed(b"Hello"))));
    assert!(PatternSetBuilder::new(Method::Bin).push("abc", false, None).is_err(), "odd length");
    assert!(PatternSetBuilder::new(Method::Bin).push("zz", false, None).is_err(), "not hex");
}

#[test]
fn binary_samples_stop_at_nul_for_string_methods() {
    // "do not use string matches for binary fetches which might contain null bytes".
    let set = build(Method::Str, false, &["ab"]);
    assert!(set.matches(Sample::Bin(Cow::Borrowed(b"ab\0cd"))), "cut at NUL: 'ab'");
    let set = build(Method::Str, false, &["abcd"]);
    assert!(!set.matches(Sample::Bin(Cow::Borrowed(b"ab\0cd"))));
}

#[test]
fn length_method() {
    let mut b = PatternSetBuilder::new(Method::Len);
    b.push("3:5", false, None).unwrap();
    let set = b.build().unwrap();
    assert!(set.matches(s("abcd")));
    assert!(!set.matches(s("ab")));
    assert!(set.matches(Sample::Bin(Cow::Borrowed(b"abc"))));
}

#[test]
fn found_and_bool_take_no_pattern() {
    let found = PatternSetBuilder::new(Method::Found).build().unwrap();
    assert!(found.matches(s("")), "present, even when empty");
    let bool_set = PatternSetBuilder::new(Method::Bool).build().unwrap();
    assert!(bool_set.matches(Sample::Bool(true)));
    assert!(!bool_set.matches(Sample::Bool(false)));
    assert!(!bool_set.matches(Sample::Int(0)));
    assert!(bool_set.matches(Sample::Int(7)), "non-zero integer is true");
    assert!(!bool_set.matches(s("0")));
    assert!(!bool_set.matches(s("abc")), "a string is parsed as an integer first");
}

fn int_match(op: Option<IntOp>, pats: &[&str], v: i64, expected: bool) {
    let mut b = PatternSetBuilder::new(Method::Int);
    for p in pats {
        b.push(p, false, op).expect("pattern");
    }
    let set = b.build().unwrap();
    assert_eq!(set.matches(Sample::Int(v)), expected, "{op:?} {pats:?} on {v}");
}

#[test]
fn integer_values_and_ranges() {
    int_match(None, &["5"], 5, true);
    int_match(None, &["5"], 6, false);
    // "1024:65535" is the unprivileged port range; "0:1023" the privileged one.
    int_match(None, &["1024:65535"], 1024, true);
    int_match(None, &["1024:65535"], 1023, false);
    int_match(None, &["1024:"], 70000, true);
    int_match(None, &["0:1023"], 0, true);
    int_match(None, &[":1023"], 1023, true);
    int_match(None, &[":1023"], 1024, false);
}

#[test]
fn integer_operators() {
    int_match(Some(IntOp::Eq), &["3", "7"], 7, true);
    int_match(Some(IntOp::Eq), &["3", "7"], 5, false);
    int_match(Some(IntOp::Ge), &["3"], 3, true);
    int_match(Some(IntOp::Gt), &["3"], 3, false);
    int_match(Some(IntOp::Gt), &["3", "5"], 4, true);
    int_match(Some(IntOp::Le), &["3"], 3, true);
    int_match(Some(IntOp::Lt), &["0"], -1, true);
    int_match(Some(IntOp::Lt), &["0"], 0, false);
    // "acl negative-length req.hdr_val(content-length) lt 0" and the ops on boundaries.
    int_match(Some(IntOp::Gt), &["9223372036854775807"], i64::MAX, false);
    int_match(Some(IntOp::Lt), &["-9223372036854775808"], i64::MIN, false);
}

#[test]
fn version_numbers_as_integers() {
    // "acl sslv3 req.ssl_ver 3:3.1": HAProxy encodes 3.0 as 0x30000 and 3.1 as 0x30001.
    int_match(None, &["3:3.1"], 0x30000, true);
    int_match(None, &["3:3.1"], 0x30001, true);
    int_match(None, &["3:3.1"], 0x0302, false);
    int_match(None, &["3:3.1"], 0x0200, false);
    int_match(None, &["3:3.1"], 0x30000 - 1, false);
}

#[test]
fn integer_range_parse_errors() {
    assert!(parse_int_pattern("5:1", None).is_err(), "empty range");
    assert!(parse_int_pattern("abc", None).is_err());
    assert!(parse_int_pattern("1:2", Some(IntOp::Eq)).is_err(), "operator with a range");
}

#[test]
fn int_method_casts_strings() {
    // The string "12abc" casts to 12 under -m int.
    let set = build(Method::Int, false, &["12"]);
    assert!(set.matches(s("12abc")));
}

fn ip_match(pattern: &str, ip: &str, expected: bool) {
    let p = IpPat::parse(pattern).expect(pattern);
    let addr: IpAddr = ip.parse().expect(ip);
    assert_eq!(p.contains(addr), expected, "{pattern} contains {ip}");
}

#[test]
fn ipv4_cidr_and_abbreviations() {
    ip_match("192.168.0.1", "192.168.0.1", true);
    ip_match("192.168.0.1", "192.168.0.2", false);
    // The doc's examples: abbreviated and masked forms.
    ip_match("192.168.1/22", "192.168.1.200", true);
    ip_match("127.1/8", "127.5.6.7", true);
    ip_match("127.1", "127.1.0.0", true);
    ip_match("127.1", "127.1.0.1", false);
    ip_match("10.0.0.12/8", "10.200.1.1", true);
    ip_match("10.12/8", "10.99.99.99", true);
    ip_match("0.0.0.0/0", "8.8.8.8", true);
}

#[test]
fn ipv6_cidr() {
    ip_match("2001:db8::/32", "2001:db8:1::5", true);
    ip_match("2001:db8::/32", "2001:db9::5", false);
    ip_match("::1", "::1", true);
    ip_match("::1", "::2", false);
}

#[test]
fn ipv4_and_ipv6_mixing_follows_7_1_6() {
    // tested IPv6 mapped ::ffff:IPv4 against an IPv4 pattern
    ip_match("10.0.0.0/8", "::ffff:10.1.2.3", true);
    ip_match("10.0.0.0/8", "::ffff:11.1.2.3", false);
    // tested IPv6 2002:IPV4:: (6to4) against an IPv4 pattern: 10.1.2.3 is 0a01:0203
    ip_match("10.0.0.0/8", "2002:0a01:0203::1", true);
    // tested IPv6 ::IPV4 (IPv4-compatible)
    ip_match("10.0.0.0/8", "::10.1.2.3", true);
    // an IPv6 address that embeds nothing never matches an IPv4 pattern
    ip_match("10.0.0.0/8", "2001:db8::1", false);
    // tested IPv4 against an IPv6 pattern: converted to ::ffff:IPv4
    ip_match("::ffff:0:0/96", "10.1.2.3", true);
    ip_match("::ffff:10.0.0.0/104", "10.1.2.3", true);
    ip_match("2001:db8::/32", "192.0.2.1", false);
}

#[test]
fn ip_pattern_rejects_host_names_and_bad_prefixes() {
    assert!(IpPat::parse("example.com").is_err(), "names are never resolved");
    assert!(IpPat::parse("10.0.0.0/33").is_err());
    assert!(IpPat::parse("2001:db8::/129").is_err());
    assert!(IpPat::parse("256.1.1.1").is_err());
}

#[test]
fn ip_method_through_the_set() {
    let mut b = PatternSetBuilder::new(Method::Ip);
    b.push("10.0.0.0/8", false, None).unwrap();
    b.push("2001:db8::/32", false, None).unwrap();
    let set = b.build().unwrap();
    assert!(set.matches(Sample::Ip("10.9.9.9".parse().unwrap())));
    assert!(set.matches(Sample::Ip("2001:db8::7".parse().unwrap())));
    assert!(!set.matches(Sample::Ip("192.0.2.1".parse().unwrap())));
    // A string sample is cast to an address first.
    assert!(set.matches(s("10.1.1.1")));
    assert!(!set.matches(s("not an ip")));
}

#[test]
fn exact_list_with_many_entries() {
    let names: Vec<String> = (0..2000).map(|i| format!("host{i}.example.com")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let set = build(Method::Str, false, &refs);
    assert!(set.matches(s("host1999.example.com")));
    assert!(!set.matches(s("host2000.example.com")));
    let icase = build(Method::Str, true, &refs);
    assert!(icase.matches(s("HOST7.EXAMPLE.COM")));
}

/// Prefix and suffix lists above the trie threshold must agree with a brute-force check.
#[test]
fn trie_threshold_agrees_with_brute_force() {
    let keys: Vec<String> = (0..40).map(|i| format!("/p{i}/")).collect();
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let beg = build(Method::Beg, false, &refs);
    let end = build(Method::End, false, &refs);
    let probes = ["/p3/x", "/p9/", "/q/", "/", "/p39/z", "/p1", "/p1/", "a/p39/", "/p40/", "p3/"];
    for probe in probes {
        let want_beg = keys.iter().any(|k| probe.starts_with(k.as_str()));
        let want_end = keys.iter().any(|k| probe.ends_with(k.as_str()));
        assert_eq!(beg.matches(s(probe)), want_beg, "beg {probe}");
        assert_eq!(end.matches(s(probe)), want_end, "end {probe}");
    }
}

#[test]
fn case_insensitive_trie() {
    let names: Vec<String> = (0..30).map(|i| format!(".Host{i}.test")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let set = build(Method::End, true, &refs);
    assert!(set.matches(s("a.HOST17.TEST")));
    assert!(!set.matches(s("a.HOST17.TESTX")));
}

#[test]
fn operators_only_with_int_and_len() {
    assert!(PatternSetBuilder::new(Method::Str).push("eq", false, Some(IntOp::Eq)).is_err());
}

#[test]
fn double_dash_ends_flags() {
    // After "--" a literal "-i" is a pattern, not the flag.
    let mut b = PatternSetBuilder::new(Method::Str);
    b.push("-i", false, None).unwrap();
    let set = b.build().unwrap();
    assert!(set.matches(s("-i")));
}

#[test]
fn method_names_and_defaults() {
    assert_eq!(Method::from_name("dom"), Some(Method::Dom));
    assert_eq!(Method::from_name("nope"), None);
    assert_eq!(Method::default_for(Kind::Str), Some(Method::Str));
    assert_eq!(Method::default_for(Kind::Bin), None, "binary needs -m");
    assert!(Method::Bin.accepts(Kind::Bin));
    assert!(!Method::Ip.accepts(Kind::Int));
    assert!(!Method::Int.accepts(Kind::Bin));
    assert!(Method::Found.accepts(Kind::Bin));
}
