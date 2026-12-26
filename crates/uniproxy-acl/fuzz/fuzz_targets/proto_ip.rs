#![no_main]

//! Binary packet and wire parsers (`protobuf`, `ungrpc`, `ip.hdr`, `ip.data`, `ip.src`, `ip.dst`,
//! `ip.proto`, `ip.fp`): extracted slices must stay within the input and IPv4/IPv6 fields must
//! agree with each other.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uniproxy_acl::cond::{AclSet, Expr};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

struct Compiled {
    pb_bin: Expr,
    pb_nested: Expr,
    pb_u32: Expr,
    pb_s64: Expr,
    ungrpc: Expr,
    ip_hdr: Expr,
    ip_data: Expr,
    ip_src: Expr,
    ip_dst: Expr,
    ip_proto: Expr,
    ip_fp: Expr,
}

fn compiled() -> &'static Compiled {
    static C: OnceLock<Compiled> = OnceLock::new();
    C.get_or_init(|| {
        let set = AclSet::new();
        Compiled {
            pb_bin: set.expr("req.body,protobuf(1)").expect("pb_bin"),
            pb_nested: set.expr("req.body,protobuf(1.2.3,int32)").expect("pb_nested"),
            pb_u32: set.expr("req.body,protobuf(2,uint32)").expect("pb_u32"),
            pb_s64: set.expr("req.body,protobuf(1,sfixed64)").expect("pb_s64"),
            ungrpc: set.expr("req.body,ungrpc(1)").expect("ungrpc"),
            ip_hdr: set.expr("req.body,ip.hdr").expect("ip_hdr"),
            ip_data: set.expr("req.body,ip.data").expect("ip_data"),
            ip_src: set.expr("req.body,ip.src").expect("ip_src"),
            ip_dst: set.expr("req.body,ip.dst").expect("ip_dst"),
            ip_proto: set.expr("req.body,ip.proto").expect("ip_proto"),
            ip_fp: set.expr("req.body,ip.fp").expect("ip_fp"),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let ctx = TestCtx { body: Some(data.to_vec()), ..TestCtx::default() };
    let mut scratch = Scratch::default();
    let c = compiled();

    for expr in [&c.pb_bin, &c.ungrpc] {
        if let Some(sample) = expr.eval(&ctx, &mut scratch)
            && let Some(bytes) = sample.as_bytes()
        {
            assert!(bytes.len() <= data.len());
        }
    }
    let _ = c.pb_nested.eval(&ctx, &mut scratch);
    let _ = c.pb_u32.eval(&ctx, &mut scratch);
    let _ = c.pb_s64.eval(&ctx, &mut scratch);

    let hdr = c.ip_hdr.eval(&ctx, &mut scratch).map(Sample::into_owned);
    let payload = c.ip_data.eval(&ctx, &mut scratch).map(Sample::into_owned);
    if let Some(Sample::Bin(h)) = &hdr {
        assert!(data.starts_with(h), "ip.hdr must be a prefix of the packet");
        if let Some(Sample::Bin(p)) = &payload {
            assert!(h.len() + p.len() <= data.len(), "ip.hdr + ip.data exceeds packet length");
        }
    }

    let src = c.ip_src.eval(&ctx, &mut scratch).map(Sample::into_owned);
    let dst = c.ip_dst.eval(&ctx, &mut scratch).map(Sample::into_owned);
    assert_eq!(src.is_some(), dst.is_some(), "ip.src and ip.dst availability must agree");
    if let (Some(Sample::Ip(s)), Some(Sample::Ip(d))) = (&src, &dst) {
        assert_eq!(s.is_ipv4(), d.is_ipv4(), "ip.src and ip.dst must share address family");
    }

    let _ = c.ip_proto.eval(&ctx, &mut scratch);
    let _ = c.ip_fp.eval(&ctx, &mut scratch);
});
