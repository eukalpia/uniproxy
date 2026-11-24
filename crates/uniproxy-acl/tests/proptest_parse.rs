//! Property tests: the parsers and evaluators never panic on arbitrary input.

use std::borrow::Cow;

use proptest::prelude::*;
use uniproxy_acl::cond::{AclSet, Registry, split_words};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::pattern::{IpPat, Method, PatternSetBuilder, parse_int_pattern};
use uniproxy_acl::sample::Sample;

/// Text that is likely to hit the grammar's special characters.
fn config_text() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(vec![
            "acl", "if", "unless", "||", "or", "!", "{", "}", "-i", "-m", "-f", "--", "-M", "-n", "-u",
            "eq", "gt", "lt", "beg", "str", "int", "reg", "path", "hdr(host)", "req.ver", "(", ")",
            ",", "'", "\"", "\\", "#", " ", "\t", "x", "1:3", "::1", "10.0.0.0/8", "lower", "field(1,/)",
            "regsub(a,b,g)", "json_query('$.a')", "map(x)", "txn.x", "\n", "%", "$", "\u{e9}", "0x41",
        ]),
        0..24,
    )
    .prop_map(|parts| parts.join(" "))
}

fn arbitrary_text() -> impl Strategy<Value = String> {
    prop_oneof![config_text(), ".{0,80}", any::<Vec<u8>>().prop_map(|b| String::from_utf8_lossy(&b).into_owned())]
}

fn registry() -> Registry {
    Registry::new()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn word_splitter_never_panics(text in arbitrary_text()) {
        let _ = split_words(&text);
    }

    #[test]
    fn acl_line_parser_never_panics(text in arbitrary_text()) {
        let mut set = AclSet::with_registry(registry());
        let _ = set.add_line(&format!("acl t {text}"));
        let _ = set.add_line(&text);
    }

    #[test]
    fn condition_parser_never_panics(text in arbitrary_text()) {
        let mut set = AclSet::with_registry(registry());
        let _ = set.add_line("acl a path -m beg /a");
        let _ = set.condition(&text);
        let _ = set.condition(&format!("if {text}"));
        let _ = set.expr(&text);
    }

    #[test]
    fn evaluation_never_panics(text in config_text(), url in ".{0,64}", header in ".{0,64}") {
        let mut set = AclSet::with_registry(registry());
        if set.add_line(&format!("acl t {text}")).is_ok()
            && let Ok(c) = set.condition("t")
        {
            let ctx = TestCtx::get(&url).header("host", &header);
            let _ = c.eval(&ctx, &mut Scratch::default());
        }
    }

    #[test]
    fn pattern_parsers_never_panic(text in ".{0,40}") {
        let _ = parse_int_pattern(&text, None);
        let _ = IpPat::parse(&text);
        let mut b = PatternSetBuilder::new(Method::Reg);
        let _ = b.push(&text, true, None);
        let mut b = PatternSetBuilder::new(Method::Bin);
        let _ = b.push(&text, false, None);
    }

    #[test]
    fn matchers_never_panic_on_arbitrary_samples(
        pattern in "[ -~]{0,12}",
        bytes in prop::collection::vec(any::<u8>(), 0..64),
        method in prop::sample::select(vec![
            Method::Str, Method::Beg, Method::End, Method::Sub, Method::Dir, Method::Dom, Method::Bin, Method::Len,
        ]),
    ) {
        let mut b = PatternSetBuilder::new(method);
        if b.push(&pattern, true, None).is_ok()
            && let Ok(set) = b.build()
        {
            let _ = set.matches(Sample::Bin(Cow::Borrowed(&bytes)));
            let _ = set.matches(Sample::Str(Cow::Borrowed(&bytes)));
        }
    }
}
