//! Property tests: the binary converters (`ip.*`, `protobuf`, `ungrpc`) and the TLS readers never
//! panic on arbitrary bytes from the network. The bytes reach the converters as a `bin(hex)`
//! operand, so the whole path from the expression to the converter is exercised.

use std::borrow::Cow;

use proptest::prelude::*;
use uniproxy_acl::cond::{AclSet, Registry};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::fetch::{ArgSpec, FetchDef};
use uniproxy_acl::sample::{Arg, Kind, Sample};
use uniproxy_acl::tls;

fn f_bin<'c>(_: &'c dyn uniproxy_acl::ctx::Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let hex = match args.first()? {
        Arg::Str(h) => h.clone(),
        Arg::Int(v) => v.to_string(),
        Arg::Net(..) => return None,
    };
    let bytes: Option<Vec<u8>> = hex
        .as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect();
    Some(Sample::Bin(Cow::Owned(bytes?)))
}

static BIN: FetchDef = FetchDef { name: "bin", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Bin, f: f_bin, each: None };

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Packets that start like IPv4 or IPv6 and carry random bytes after that.
fn packet() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 1..160),
        (prop::collection::vec(any::<u8>(), 0..120)).prop_map(|rest| {
            let mut v = vec![0x45];
            v.extend(rest);
            v
        }),
        (prop::collection::vec(any::<u8>(), 0..120)).prop_map(|rest| {
            let mut v = vec![0x60];
            v.extend(rest);
            v
        }),
    ]
}

const IP_CONVERTERS: &[&str] = &[
    "ip.hdr", "ip.data", "ip.fp", "ip.fp(7)", "ip.dst", "ip.src", "ip.proto", "ip.tos", "ip.ttl", "ip.ver",
    "ip.df", "tcp.src", "tcp.dst", "tcp.win", "tcp.seq", "tcp.flags", "tcp.options_list", "tcp.options.mss",
    "tcp.options.wscale", "tcp.options.tsval",
];

const PROTO_CONVERTERS: &[&str] = &[
    "protobuf(1)",
    "protobuf(1.2)",
    "protobuf(2,int32)",
    "protobuf(3.1,sint64)",
    "protobuf(59.1,double)",
    "protobuf(4,float)",
    "protobuf(5,fixed32)",
    "protobuf(6,sfixed64)",
    "ungrpc(1)",
    "ungrpc(1.2,uint32)",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn ip_and_tcp_converters_never_panic(bytes in packet()) {
        let mut reg = Registry::new();
        reg = reg.with_fetch(&BIN);
        let set = AclSet::with_registry(reg);
        let h = hex(&bytes);
        for conv in IP_CONVERTERS {
            let e = set.expr(&format!("bin({h}),{conv}")).unwrap_or_else(|err| panic!("{conv}: {err}"));
            let _ = e.eval(&TestCtx::default(), &mut Scratch::default());
        }
    }

    #[test]
    fn protobuf_and_grpc_never_panic(bytes in prop::collection::vec(any::<u8>(), 1..200)) {
        let reg = Registry::new().with_fetch(&BIN);
        let set = AclSet::with_registry(reg);
        let h = hex(&bytes);
        for conv in PROTO_CONVERTERS {
            let e = set.expr(&format!("bin({h}),{conv}")).unwrap_or_else(|err| panic!("{conv}: {err}"));
            let _ = e.eval(&TestCtx::default(), &mut Scratch::default());
        }
    }

    #[test]
    fn tls_readers_never_panic(
        head in prop::sample::select(vec![0x14u8, 0x16, 0x17, 0xff, 0x00]),
        bytes in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        let mut buf = vec![head, 3, 3];
        buf.extend(bytes);
        let _ = tls::client_hello(&buf);
        let _ = tls::handshake_type(&buf);
    }
}
