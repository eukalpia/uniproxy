#![no_main]

//! Arbitrary bytes as the request body, run through every converter that parses binary or
//! text input. None may panic, and each must finish (libFuzzer's timeout catches loops).

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uniproxy_acl::cond::{AclSet, Expr};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;

const EXPRS: &[&str] = &[
    "req.body,protobuf(1)",
    "req.body,protobuf(1.2.3,int32)",
    "req.body,protobuf(2,uint32)",
    "req.body,protobuf(1,sfixed64)",
    "req.body,ungrpc(1)",
    "req.body,ungrpc(1.2,uint64)",
    "req.body,ip.fp",
    "req.body,ip.fp(7)",
    "req.body,ip.src",
    "req.body,ip.dst",
    "req.body,ip.data",
    "req.body,ip.hdr",
    "req.body,ip.proto",
    "req.body,eth.data",
    "req.body,eth.vlan",
    "req.body,eth.src",
    "req.body,tcp.options_list",
    "req.body,tcp.options.mss",
    "req.body,tcp.options.sack",
    "req.body,tcp.options.tsval",
    "req.body,tcp.flags",
    "req.body,b64dec",
    "req.body,ub64dec",
    "req.body,url_dec",
    "req.body,hex2i",
    "req.body,json_query('$.a.b')",
    "req.body,json_query('$.a[0]',int)",
    "req.body,jwt_header_query('$.alg')",
    "req.body,jwt_payload_query('$.sub')",
    "req.body,jwt_verify_secret(HS256,secret)",
    "req.body,fix_is_valid",
    "req.body,fix_tag_value(35)",
    "req.body,field(2,/)",
    "req.body,word(-1,/)",
    "req.body,regsub(a+,b,g)",
    "req.body,host_only",
    "req.body,port_only",
    "req.body,be2dec(:,3)",
    "req.body,be2hex(:,2,1)",
    "req.body,le2dec(-,4)",
    "req.body,tr(a-z,A-Z)",
    "req.body,has_ctl",
    "req.body,param(x)",
    "req.body,language(en;fr)",
    "req.body,bytes(1,3)",
    "req.body,aes_gcm_dec(128,'AAAAAAAAAAAAAAAA','AAAAAAAAAAAAAAAAAAAAAA==','AAAAAAAAAAAAAAAAAAAAAA==')",
];

fn compiled() -> &'static Vec<Expr> {
    static E: OnceLock<Vec<Expr>> = OnceLock::new();
    E.get_or_init(|| {
        let set = AclSet::new();
        EXPRS.iter().map(|e| set.expr(e).unwrap_or_else(|err| panic!("{e}: {err:?}"))).collect()
    })
}

fuzz_target!(|data: &[u8]| {
    let ctx = TestCtx { body: Some(data.to_vec()), ..TestCtx::default() };
    let mut scratch = Scratch::default();
    for e in compiled() {
        let _ = e.eval(&ctx, &mut scratch);
    }
});
