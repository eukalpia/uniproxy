//! The rfc7239_* converters (configuration.txt 7.3.1), run end to end. The expected values are
//! the ones http_ext.c gives for the same inputs.

use std::borrow::Cow;
use std::net::IpAddr;
use std::path::PathBuf;

use uniproxy_acl::cond::{AclSet, Registry};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::{Ctx, TestCtx};
use uniproxy_acl::fetch::{ArgSpec, FetchDef};
use uniproxy_acl::sample::{Arg, Kind, Sample};

/// `str(text)`: a literal string (empty without an argument).
fn f_str<'c>(_: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    match args.first() {
        None => Some(Sample::Str(Cow::Owned(Vec::new()))),
        Some(Arg::Str(s)) => Some(Sample::Str(Cow::Owned(s.clone().into_bytes()))),
        Some(Arg::Int(v)) => Some(Sample::Str(Cow::Owned(v.to_string().into_bytes()))),
        Some(Arg::Net(..)) => None,
    }
}

/// `int(n)`: an integer literal.
fn f_int<'c>(_: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    match args.first()? {
        Arg::Int(v) => Some(Sample::Int(*v)),
        _ => None,
    }
}

/// `ip(addr)`: an address literal.
fn f_ip<'c>(_: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let Arg::Str(s) = args.first()? else { return None };
    Some(Sample::Ip(s.parse::<IpAddr>().ok()?))
}

static STR: FetchDef = FetchDef { name: "str", args: ArgSpec::Some { min: 0, max: 1 }, out: Kind::Str, f: f_str, each: None };
static INT: FetchDef = FetchDef { name: "int", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Int, f: f_int, each: None };
static IP: FetchDef = FetchDef { name: "ip", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Ip, f: f_ip, each: None };

fn set() -> AclSet {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rfc7239-tests");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let reg = Registry::new().with_fetch(&STR).with_fetch(&INT).with_fetch(&IP);
    AclSet::with_registry(reg).with_base_dir(dir)
}

fn run(expr: &str) -> Option<Sample<'static>> {
    let e = set().expr(expr).unwrap_or_else(|err| panic!("compile {expr}: {err}"));
    let mut scratch = Scratch::default();
    e.eval(&TestCtx::default(), &mut scratch).map(|v| v.into_owned())
}

fn check(expr: &str, expected: Option<Sample<'static>>) {
    assert_eq!(run(expr), expected, "{expr}");
}

fn st(text: &str) -> Option<Sample<'static>> {
    Some(Sample::Str(Cow::Owned(text.as_bytes().to_vec())))
}

fn ip(text: &str) -> Option<Sample<'static>> {
    Some(Sample::Ip(text.parse().unwrap()))
}

fn int(v: i64) -> Option<Sample<'static>> {
    Some(Sample::Int(v))
}

#[test]
fn field_examples_from_the_doc() {
    check("str('proto=https;host=\"haproxy.org:80\"'),rfc7239_field(host)", st("haproxy.org:80"));
    check("str('proto=https;host=\"haproxy.org:80\"'),rfc7239_field(proto)", st("https"));
    let full = "proto=https;host=\"haproxy.org:80\";for=\"127.0.0.1:9999\"";
    check(&format!("str('{full}'),rfc7239_field(for)"), st("127.0.0.1:9999"));
    // Absent field: no value.
    check(&format!("str('{full}'),rfc7239_field(by)"), None);
}

/// An address of IPv6 may end as one of IPv4.
#[test]
fn an_address_of_ipv4_within_one_of_ipv6_is_read() {
    for node in ["[::ffff:192.0.2.1]", "[::ffff:192.0.2.1]:80", "[64:ff9b::192.0.2.33]"] {
        check(&format!("str('for=\"{node}\"'),rfc7239_field(for)"), st(node));
        check(&format!("str('for=\"{node}\"'),rfc7239_is_valid"), Some(Sample::Bool(true)));
    }
    check("str('for=\"[::ffff:192.0.2.1]:80\"'),rfc7239_field(for),rfc7239_n2nn", ip("::ffff:192.0.2.1"));
    check("str('host=\"[::ffff:192.0.2.1]:80\"'),rfc7239_field(host)", st("[::ffff:192.0.2.1]:80"));
    for bad in ["[::ffff:192.0.2]", "[::ffff:192.0.2.256]", "[192.0.2.1]", "[::ffff:192.0.2.1", "[::1.]", "[fe80::1%1]"] {
        check(&format!("str('for=\"{bad}\"'),rfc7239_is_valid"), Some(Sample::Bool(false)));
    }
}

#[test]
fn is_valid_examples_from_the_doc() {
    check("str('for=127.0.0.1;proto=http'),rfc7239_is_valid", Some(Sample::Bool(true)));
    check("str('proto=custom'),rfc7239_is_valid", Some(Sample::Bool(false)));
}

#[test]
fn a_partial_header_is_valid_when_it_has_a_field() {
    check("str('for=127.0.0.1'),rfc7239_is_valid", Some(Sample::Bool(true)));
    check("str('for=127.0.0.1'),rfc7239_field(proto)", None);
    // An empty value is not compliant.
    check("str(),rfc7239_is_valid", Some(Sample::Bool(false)));
}

#[test]
fn a_trailing_separator_or_a_repeated_field_is_not_compliant() {
    check("str('for=1.2.3.4;proto=https;'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('for=1.2.3.4;for=5.6.7.8'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('for=1.2.3.4;for=5.6.7.8'),rfc7239_field(for)", None);
}

#[test]
fn once_all_four_fields_are_read_the_rest_is_not_looked_at() {
    // HAProxy stops reading at the fourth field, so trailing garbage does not make it invalid.
    let h = "for=1.2.3.4;by=1.2.3.5;host=a;proto=http;garbage!!";
    check(&format!("str('{h}'),rfc7239_is_valid"), Some(Sample::Bool(true)));
    check(&format!("str('{h}'),rfc7239_field(for)"), st("1.2.3.4"));
}

#[test]
fn ports_need_quotes_and_are_1_to_65535() {
    check("str('for=127.0.0.1:80'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('for=\"127.0.0.1:80\"'),rfc7239_is_valid", Some(Sample::Bool(true)));
    check("str('for=\"127.0.0.1:65535\"'),rfc7239_is_valid", Some(Sample::Bool(true)));
    check("str('for=\"127.0.0.1:65536\"'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('for=\"127.0.0.1:0\"'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('for=\"127.0.0.1:\"'),rfc7239_is_valid", Some(Sample::Bool(false)));
}

#[test]
fn quoted_ipv6_is_compliant_unquoted_is_not() {
    check("str('for=\"[2001:db8::1]:4711\"'),rfc7239_is_valid", Some(Sample::Bool(true)));
    check("str('for=\"[2001:db8::1]:4711\"'),rfc7239_field(for)", st("[2001:db8::1]:4711"));
    check("str('for=[::1]'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('for=\"[::1]'),rfc7239_is_valid", Some(Sample::Bool(false)));
}

#[test]
fn malformed_values_are_not_compliant() {
    // Leading zero, octet over 255, too long for an IPv4 address, not an address at all.
    check("str('for=01.2.3.4'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('for=256.2.3.4'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('for=1111111111111111'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('for=abc'),rfc7239_is_valid", Some(Sample::Bool(false)));
    // Unclosed quote, unknown parameter, wrong protocol.
    check("str('for=\"1.2.3.4'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('x=1'),rfc7239_is_valid", Some(Sample::Bool(false)));
    check("str('proto=httpx'),rfc7239_is_valid", Some(Sample::Bool(false)));
}

#[test]
fn an_empty_host_is_accepted_as_in_haproxy() {
    check("str('host=;proto=http'),rfc7239_field(host)", st(""));
}

#[test]
fn nodename_and_nodeport_of_a_node() {
    check("str('127.0.0.1:9999'),rfc7239_n2nn", ip("127.0.0.1"));
    check("str('127.0.0.1:9999'),rfc7239_n2np", int(9999));
    check("str('[ab:cd:ff:ff:ff:ff:ff:ff]:9998'),rfc7239_n2nn", ip("ab:cd:ff:ff:ff:ff:ff:ff"));
    check("str('[ab:cd:ff:ff:ff:ff:ff:ff]:9998'),rfc7239_n2np", int(9998));
    check("str('_name:_port'),rfc7239_n2nn", st("_name"));
    check("str('_name:_port'),rfc7239_n2np", st("_port"));
    check("str('unknown'),rfc7239_n2nn", st("unknown"));
    // A node without a port has no nodeport; `unknown` has none either.
    check("str('127.0.0.1'),rfc7239_n2np", None);
    check("str('unknown'),rfc7239_n2np", None);
    // Port 0 and a broken address are not nodes.
    check("str('127.0.0.1:0'),rfc7239_n2np", None);
    check("str('1.2.3.4.5'),rfc7239_n2nn", None);
    // Trailing bytes after the node are not checked, as in HAProxy.
    check("str('127.0.0.1junk'),rfc7239_n2nn", ip("127.0.0.1"));
}

#[test]
fn building_a_nodename() {
    check("ip(192.0.2.1),rfc7239_nn", st("192.0.2.1"));
    check("ip(::1),rfc7239_nn", st("[::1]"));
    check("str(test),rfc7239_nn", st("_test"));
    check("str(),rfc7239_nn", st("unknown"));
    check("str('a:b'),rfc7239_nn", None);
    check("int(12),rfc7239_nn", st("_12"));
}

#[test]
fn building_a_nodeport() {
    check("int(12),rfc7239_np", st("12"));
    // An unsigned 32-bit print, as HAProxy's %u of the value.
    check("int(-1),rfc7239_np", st("4294967295"));
    check("str(test),rfc7239_np", st("_test"));
    check("str(),rfc7239_np", None);
    check("str('a:b'),rfc7239_np", None);
    // An address goes through its text, which is an obfuscated name here.
    check("ip(1.2.3.4),rfc7239_np", st("_1.2.3.4"));
}

#[test]
fn the_built_node_is_compliant() {
    // The doc's example: `for="[::1]:8080"` built from an address and a port.
    let built = "for=\"[::1]:8080\"";
    check("ip(::1),rfc7239_nn,rfc7239_is_valid", Some(Sample::Bool(false)));
    check(&format!("str('{built}'),rfc7239_is_valid"), Some(Sample::Bool(true)));
}

#[test]
fn a_bad_field_name_is_a_configuration_error() {
    let err = set().expr("str(a),rfc7239_field(nope)").unwrap_err();
    assert!(err.message.contains("unknown field 'nope'"), "{}", err.message);
    assert!(set().expr("str(a),rfc7239_field").is_err());
}
