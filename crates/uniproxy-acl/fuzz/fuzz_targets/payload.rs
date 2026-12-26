#![no_main]

//! Fetches that read the first bytes of a connection (`distcc_param`, `distcc_body`,
//! `req.payload_lv`): what they give lies within the bytes, and more bytes do not change a number.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uniproxy_acl::cond::{AclSet, Expr};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

struct Compiled {
    params: Vec<Expr>,
    parts: Vec<Expr>,
}

fn compiled() -> &'static Compiled {
    static C: OnceLock<Compiled> = OnceLock::new();
    C.get_or_init(|| {
        let set = AclSet::new();
        let expr = |text: &&str| set.expr(text).expect("expression");
        Compiled {
            params: ["distcc_param(DOTI)", "distcc_param(ARGV,2)", "distcc_param(DONE)"].iter().map(expr).collect(),
            parts: ["distcc_body(DOTI)", "distcc_body(ARGV,3)", "req.payload_lv(0,2)", "req.payload_lv(1,4,+1)"].iter().map(expr).collect(),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let c = compiled();
    let mut scratch = Scratch::default();
    let of = |bytes: &[u8]| TestCtx { req_payload: Some(bytes.to_vec()), ..TestCtx::default() };
    let (whole, half) = (of(data), of(&data[..data.len() / 2]));
    for expr in &c.parts {
        if let Some(Sample::Bin(part)) = expr.eval(&whole, &mut scratch) {
            assert!(part.is_empty() || data.windows(part.len()).any(|w| w == &*part));
        }
    }
    for expr in &c.params {
        let early = expr.eval(&half, &mut scratch).map(Sample::into_owned);
        if early.is_some() {
            assert_eq!(early, expr.eval(&whole, &mut scratch).map(Sample::into_owned));
        }
    }
});
