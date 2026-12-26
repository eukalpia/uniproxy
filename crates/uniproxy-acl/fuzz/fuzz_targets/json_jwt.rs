#![no_main]

//! `json_query` and JWT converters (`jwt_header_query`, `jwt_payload_query`, `jwt_verify_secret`):
//! verifies type discipline, determinism, and that an HS256 verification succeeds only when the
//! token header names `HS256`.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uniproxy_acl::cond::{AclSet, Expr};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

struct Compiled {
    json_str: Expr,
    json_int: Expr,
    json_arr: Expr,
    jwt_alg: Expr,
    jwt_sub: Expr,
    jwt_verify: Expr,
}

fn compiled() -> &'static Compiled {
    static C: OnceLock<Compiled> = OnceLock::new();
    C.get_or_init(|| {
        let set = AclSet::new();
        Compiled {
            json_str: set.expr("req.body,json_query('$.a.b')").expect("json_str"),
            json_int: set.expr("req.body,json_query('$.n',int)").expect("json_int"),
            json_arr: set.expr("req.body,json_query('$.items[0]')").expect("json_arr"),
            jwt_alg: set.expr("req.body,jwt_header_query('$.alg')").expect("jwt_alg"),
            jwt_sub: set.expr("req.body,jwt_payload_query('$.sub')").expect("jwt_sub"),
            jwt_verify: set.expr("req.body,jwt_verify_secret(HS256,secret)").expect("jwt_verify"),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let ctx = TestCtx { body: Some(data.to_vec()), ..TestCtx::default() };
    let mut scratch = Scratch::default();
    let c = compiled();

    let s1 = c.json_str.eval(&ctx, &mut scratch).map(Sample::into_owned);
    assert_eq!(c.json_str.eval(&ctx, &mut scratch).map(Sample::into_owned), s1);
    if let Some(v) = &s1 {
        assert!(matches!(v, Sample::Str(_)));
    }
    if let Some(v) = c.json_int.eval(&ctx, &mut scratch) {
        assert!(matches!(v, Sample::Int(_)));
    }
    let _ = c.json_arr.eval(&ctx, &mut scratch);

    let alg = c.jwt_alg.eval(&ctx, &mut scratch).map(Sample::into_owned);
    let _ = c.jwt_sub.eval(&ctx, &mut scratch);
    let verified = c.jwt_verify.eval(&ctx, &mut scratch).map(Sample::into_owned);
    if matches!(verified, Some(Sample::Int(1))) {
        assert_eq!(
            alg.as_ref().and_then(Sample::as_bytes),
            Some(&b"HS256"[..]),
            "HS256 verification succeeded for non-HS256 header"
        );
    }
});
