#![no_main]

//! Arbitrary bytes as the client certificate. Every `ssl_c_*` fetch must return without
//! panicking, for several argument shapes, and a sample must have the fetch's declared type.
//! The SHA-1 fetch always gives 20 bytes.

use libfuzzer_sys::fuzz_target;
use uniproxy_acl::ctx::{Ctx, TestCtx};
use uniproxy_acl::fetch;
use uniproxy_acl::sample::{Arg, Sample};

const FETCHES: &[&str] = &[
    "ssl_c_s_dn",
    "ssl_c_i_dn",
    "ssl_c_serial",
    "ssl_c_sha1",
    "ssl_c_notbefore",
    "ssl_c_notafter",
    "ssl_c_version",
    "ssl_c_sig_alg",
    "ssl_c_key_alg",
    "ssl_c_san",
    "ssl_c_err",
    "ssl_c_ca_err",
    "ssl_c_ca_err_depth",
];

fuzz_target!(|data: &[u8]| {
    let ctx = TestCtx {
        ssl: true,
        client_cert: Some(data.to_vec()),
        ..TestCtx::default()
    };
    let dyn_ctx: &dyn Ctx = &ctx;
    let shapes = [
        vec![],
        vec![Arg::Str("CN".into())],
        vec![
            Arg::Str("CN".into()),
            Arg::Int(-1),
            Arg::Str("rfc2253".into()),
        ],
        vec![
            Arg::Str(String::new()),
            Arg::Int(0),
            Arg::Str("rfc2253".into()),
        ],
    ];
    for name in FETCHES {
        let def = fetch::lookup(name).expect("every fetch is in the table");
        for args in &shapes {
            let Some(sample) = (def.f)(dyn_ctx, args) else {
                continue;
            };
            assert_eq!(sample.kind(), def.out, "{name} answers its declared type");
            if let ("ssl_c_sha1", Sample::Bin(digest)) = (*name, &sample) {
                assert_eq!(digest.len(), 20, "SHA-1 is 20 bytes");
            }
        }
    }
});
