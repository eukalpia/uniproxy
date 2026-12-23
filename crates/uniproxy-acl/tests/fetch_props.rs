//! Robustness: no fetch or argument check may panic on arbitrary input.

use crate::fetch_common;

use proptest::prelude::*;

use uniproxy_acl::ctx::{Ctx, TestCtx};
use uniproxy_acl::fetch::{self, check_args};
use uniproxy_acl::sample::Arg;

/// Bytes that matter to the parsers: separators, quotes, OWS, delimiters, controls, UTF-8.
fn interesting_byte() -> impl Strategy<Value = u8> {
    prop_oneof![
        Just(b','),
        Just(b';'),
        Just(b'='),
        Just(b' '),
        Just(b'\t'),
        Just(b'"'),
        Just(b'?'),
        Just(b'&'),
        Just(b'/'),
        Just(b'%'),
        Just(b':'),
        Just(b'['),
        Just(b']'),
        Just(b'.'),
        Just(b'*'),
        Just(b'+'),
        Just(b'-'),
        Just(b'0'),
        Just(b'9'),
        Just(b'A'),
        Just(b'a'),
        Just(0u8),
        Just(0xffu8),
        any::<u8>(),
    ]
}

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(interesting_byte(), 0..max)
}

fn arg() -> impl Strategy<Value = Arg> {
    prop_oneof![
        any::<i64>().prop_map(Arg::Int),
        bytes(12).prop_map(|b| Arg::Str(String::from_utf8_lossy(&b).into_owned())),
        Just(Arg::Str("with_qm".into())),
        Just(Arg::Str("i".into())),
        Just(Arg::Str("ms".into())),
        Just(Arg::Str("host".into())),
    ]
}

fn ctx() -> impl Strategy<Value = TestCtx> {
    (
        prop::option::of(bytes(64)),
        prop::option::of(bytes(64)),
        prop::option::of(bytes(16)),
        prop::collection::vec((bytes(12), bytes(48)), 0..6),
        prop::collection::vec((bytes(12), bytes(48)), 0..4),
        prop::option::of(bytes(32)),
        any::<bool>(),
    )
        .prop_map(|(url, host, sni, req_h, res_h, body, ssl)| {
            let mut c = TestCtx::get("/");
            c.url = url;
            c.sni = sni;
            c.ssl = ssl;
            c.headers = req_h;
            if let Some(h) = host {
                c.headers.push((b"Host".to_vec(), h));
            }
            c.res_headers = res_h;
            c.body = body;
            c.counters.push(("be_conn".into(), Some("be".into()), 1));
            c
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn no_fetch_panics_on_arbitrary_context_and_arguments(
        c in ctx(),
        args in prop::collection::vec(arg(), 0..4),
    ) {
        let dyn_ctx: &dyn Ctx = &c;
        for def in fetch::table() {
            let _ = (def.f)(dyn_ctx, &args);
        }
    }

    #[test]
    fn argument_checks_never_panic(args in prop::collection::vec(arg(), 0..4)) {
        for def in fetch::table() {
            let _ = check_args(def, &args);
        }
    }

    #[test]
    fn header_fetches_agree_with_their_own_counts(
        headers in prop::collection::vec((bytes(6), bytes(40)), 0..8),
        occ in -9i64..10,
    ) {
        let mut c = TestCtx::get("/");
        c.headers = headers;
        let name = Arg::Str("ab".into());
        let count = fetch_common::int(fetch_common::run("req.hdr_cnt", &c, std::slice::from_ref(&name))).unwrap_or(0);
        let got = fetch_common::run("req.hdr", &c, &[name, Arg::Int(occ)]);
        let valid = occ != 0 && occ.unsigned_abs() <= count as u64;
        prop_assert_eq!(got.is_some(), valid);
    }
}

#[test]
fn oversized_and_extreme_integer_arguments_fail_cleanly() {
    let c = TestCtx::get("/");
    assert!(fetch_common::run("date", &c, &[Arg::Int(i64::MAX)]).is_none());
    // MIN + now is representable (no overflow), so it is a negative epoch value, not a failure.
    let far_past = fetch_common::int(fetch_common::run(
        "date",
        &c,
        &[Arg::Int(i64::MIN), Arg::Str("ms".into())],
    ));
    assert!(far_past.is_some_and(|v| v < 0));
    assert!(
        fetch_common::run("date", &c, &[Arg::Int(i64::MIN + 1), Arg::Str("ms".into())]).is_some()
    );
    assert!(fetch_common::run("hdr", &c, &[Arg::Str("x".into()), Arg::Int(i64::MIN)]).is_none());
    assert!(fetch_common::run("rand", &c, &[Arg::Int(i64::MIN)]).is_none());
    assert!(fetch_common::run("uuid", &c, &[Arg::Int(i64::MAX)]).is_none());
}
