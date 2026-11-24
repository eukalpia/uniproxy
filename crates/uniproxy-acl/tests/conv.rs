//! Converters (configuration.txt 7.3.1). Each case is a sample expression from the documentation
//! (or a published test vector) run end-to-end through the parser and the converter.

use std::borrow::Cow;
use std::net::IpAddr;
use std::path::PathBuf;

use uniproxy_acl::cond::{AclSet, Registry};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::{Ctx, TestCtx};
use uniproxy_acl::fetch::{ArgSpec, FetchDef};
use uniproxy_acl::sample::{Arg, Kind, Sample};

// --- Stand-in fetches ----------------------------------------------------------------------------

/// `str(text)`: a literal string.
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
        Arg::Str(s) => Some(Sample::Int(s.parse().ok()?)),
        Arg::Net(..) => None,
    }
}

/// `bin(hex)`: a binary sample from hex digit pairs.
fn f_bin<'c>(_: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    // Canonical decimal arguments (no leading zero) arrive as integers; to_string is exact.
    let h = match args.first()? {
        Arg::Str(h) => h.clone(),
        Arg::Int(v) => v.to_string(),
        Arg::Net(..) => return None,
    };
    let bytes: Option<Vec<u8>> = h
        .as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect();
    Some(Sample::Bin(Cow::Owned(bytes?)))
}

/// `ip(addr)`: an address literal.
fn f_ip<'c>(_: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let Arg::Str(s) = args.first()? else { return None };
    Some(Sample::Ip(s.parse::<IpAddr>().ok()?))
}

/// `var(name)`: the context's variable, for the variable-taking converters.
fn f_var<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let Arg::Str(name) = args.first()? else { return None };
    ctx.var(name)
}

/// `hdr(name)`: a request header value.
fn f_hdr<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let Arg::Str(name) = args.first()? else { return None };
    for i in 0..ctx.req_header_count() {
        let (n, v) = ctx.req_header(i)?;
        if n.eq_ignore_ascii_case(name.as_bytes()) {
            return Some(Sample::Str(Cow::Borrowed(v)));
        }
    }
    None
}

static STR: FetchDef = FetchDef { name: "str", args: ArgSpec::Some { min: 0, max: 1 }, out: Kind::Str, f: f_str, each: None };
static INT: FetchDef = FetchDef { name: "int", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Int, f: f_int, each: None };
static BIN: FetchDef = FetchDef { name: "bin", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Bin, f: f_bin, each: None };
static IP: FetchDef = FetchDef { name: "ip", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Ip, f: f_ip, each: None };
static VAR: FetchDef = FetchDef { name: "var", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Str, f: f_var, each: None };
static HDR: FetchDef = FetchDef { name: "hdr", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Str, f: f_hdr, each: None };

fn temp_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conv-tests");
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn set() -> AclSet {
    let reg = Registry::new()
        .with_fetch(&STR)
        .with_fetch(&INT)
        .with_fetch(&BIN)
        .with_fetch(&IP)
        .with_fetch(&VAR)
        .with_fetch(&HDR);
    AclSet::with_registry(reg).with_base_dir(temp_dir())
}

/// Evaluates a sample expression with `ctx`. Panics with the expression if it does not compile.
fn run(expr: &str) -> Option<Sample<'static>> {
    run_ctx(expr, &TestCtx::default())
}

fn run_ctx(expr: &str, ctx: &TestCtx) -> Option<Sample<'static>> {
    let s = set();
    let e = s.expr(expr).unwrap_or_else(|err| panic!("compile {expr}: {err}"));
    let mut scratch = Scratch::default();
    e.eval(ctx, &mut scratch).map(|v| v.into_owned())
}

fn st(text: &str) -> Option<Sample<'static>> {
    Some(Sample::Str(Cow::Owned(text.as_bytes().to_vec())))
}

fn bin(bytes: &[u8]) -> Option<Sample<'static>> {
    Some(Sample::Bin(Cow::Owned(bytes.to_vec())))
}

fn int(v: i64) -> Option<Sample<'static>> {
    Some(Sample::Int(v))
}

fn check(expr: &str, expected: Option<Sample<'static>>) {
    let got = run(expr);
    assert_eq!(got, expected, "{expr}");
}

// --- Integer converters --------------------------------------------------------------------------

#[test]
fn integer_arithmetic_and_bit_operators() {
    check("int(10),add(5)", int(15));
    check("int(10),sub(15)", int(-5));
    check("int(7),mul(6)", int(42));
    check("int(42),div(5)", int(8));
    check("int(42),mod(5)", int(2));
    check("int(42),div(0)", int(i64::MAX));
    check("int(42),mod(0)", int(0));
    check("int(12),and(10)", int(8));
    check("int(12),or(10)", int(14));
    check("int(12),xor(10)", int(6));
    check("int(5),neg", int(-5));
    check("int(0),neg", int(0));
    check("int(0),cpl", int(-1));
    check("int(3),bool", Some(Sample::Bool(true)));
    check("int(0),bool", Some(Sample::Bool(false)));
    check("int(3),odd", Some(Sample::Bool(true)));
    check("int(4),even", Some(Sample::Bool(true)));
    check("int(0),not", Some(Sample::Bool(true)));
    check("int(7),not", Some(Sample::Bool(false)));
    // "htonl": the 32-bit network-order value of 1 is 0x01000000.
    check("int(1),htonl", int(0x0100_0000));
}

#[test]
fn integer_add_takes_a_variable_argument() {
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.n".to_owned(), Sample::Int(3)));
    assert_eq!(run_ctx("int(2),add(txn.n)", &ctx), int(5));
    assert_eq!(run_ctx("int(2),add(txn.missing)", &ctx), None);
}

#[test]
fn integer_operator_arguments_must_be_integers() {
    let s = set();
    assert!(s.expr("int(1),add(abc)").unwrap_err().message.contains("integer or a variable"));
    assert!(s.expr("int(1),add").unwrap_err().message.contains("expects 1"));
}

// --- Strings -------------------------------------------------------------------------------------

#[test]
fn case_length_reverse_and_cut() {
    check("str(Hello),lower", st("hello"));
    check("str(Hello),upper", st("HELLO"));
    check("str(hello),length", int(5));
    // "example.com" -> "moc.elpmaxe"; "ab cd" -> "dc ba".
    check("str(example.com),reverse", st("moc.elpmaxe"));
    check("str(ab cd),reverse", st("dc ba"));
    check("str(www.example.com.),reverse_dom", st("com.example.www"));
    check("str(www.example.com),reverse_dom", st("com.example.www"));
    check("str(a..b),reverse_dom", None);
    check("str(ab\r\nzz),cut_crlf", st("ab"));
    check("str(ab\nzz),cut_crlf", st("ab"));
}

#[test]
fn trimming_with_character_sets() {
    check("str(  //abc//  ),ltrim( /)", st("abc//  "));
    check("str(  //abc//  ),rtrim( /)", st("  //abc"));
    check("str(xxaxx),ltrim(x),rtrim(x)", st("a"));
}

#[test]
fn field_examples_from_the_doc() {
    // "str(f1_f2_f3__f5),field(4,_)" and the rest of the 7.3.1 examples.
    check("str(f1_f2_f3__f5),field(4,_)", st(""));
    check("str(f1_f2_f3__f5),field(5,_)", st("f5"));
    check("str(f1_f2_f3__f5),field(2,_,0)", st("f2_f3__f5"));
    check("str(f1_f2_f3__f5),field(2,_,2)", st("f2_f3"));
    check("str(f1_f2_f3__f5),field(-2,_,3)", st("f2_f3_"));
    check("str(f1_f2_f3__f5),field(-3,_,0)", st("f1_f2_f3"));
    check("str(f1_f2_f3__f5),field(9,_)", None);
}

#[test]
fn word_examples_from_the_doc() {
    check("str(f1_f2_f3__f5),word(4,_)", st("f5"));
    check("str(f1_f2_f3__f5),word(5,_)", None);
    check("str(f1_f2_f3__f5),word(2,_,0)", st("f2_f3__f5"));
    check("str(f1_f2_f3__f5),word(3,_,2)", st("f3__f5"));
    check("str(f1_f2_f3__f5),word(-2,_,3)", st("f1_f2_f3"));
    check("str(f1_f2_f3__f5),word(-3,_,0)", st("f1_f2"));
    check("str(/f1/f2/f3/f4),word(1,/)", st("f1"));
    // The doc's example for "/f1////f2/f3/f4" says f2, which contradicts its own rule that
    // consecutive delimiters are one delimiter and empty words are skipped. The rule is
    // followed here: word 1 is f1.
    check("str(/f1////f2/f3/f4),word(1,/)", st("f1"));
}

#[test]
fn field_index_zero_is_a_configuration_error() {
    assert!(set().expr("str(a),field(0,_)").is_err());
}

#[test]
fn param_examples_from_the_doc() {
    check("str(a=b&c=d&a=r),param(a)", st("b"));
    check("str(a&b=c),param(a)", st(""));
    check("str(a=&b&c=a),param(b)", st(""));
    check("str(a=1;b=2;c=4),param(b,;)", st("2"));
    check("str(a=1;b=2;c=4),param(c,0x3B)", st("4"));
    check("str(a=b),param(zz)", None);
}

#[test]
fn url_encoding() {
    check("str(a b&c),url_enc", st("a%20b%26c"));
    check("str(a-b_c.d~e),url_enc", st("a-b_c.d~e"));
    check("str(a%20b+c),url_dec", st("a b+c"));
    // '+' becomes a space only after '?', unless the form flag is set.
    check("str(x?a=1+2),url_dec", st("x?a=1 2"));
    check("str(x+y),url_dec(1)", st("x y"));
    check("str(%zz%4),url_dec", st("%zz%4"));
}

#[test]
fn regsub_examples_from_the_doc() {
    // "de-duplicate '/' in header x-path"
    check(r"str(/////a///b/c/xzxyz/),regsub('/+','/','g')", st("/a/b/c/xzxyz/"));
    // "drop all leading '?', ';' and '&'"
    check(r"str(?;&abc),regsub([?;&]*,'')", st("abc"));
    // capture groups and backreferences, case insensitive
    check(r#"str(FOO12),regsub("(foo|bar)([0-9]+)?","\2\1",i)"#, st("12FOO"));
    check(r"str(foo),regsub(foo,blah,g)", st("blah"));
    assert!(set().expr("str(a),regsub(a,b,q)").is_err(), "unknown flag");
    assert!(set().expr("str(a),regsub((,b)").is_err(), "bad regex");
}

#[test]
fn strcmp_and_secure_memcmp_against_a_variable() {
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.host".to_owned(), Sample::Str(Cow::Owned(b"example.com".to_vec()))));
    assert_eq!(run_ctx("str(example.com),strcmp(txn.host)", &ctx), int(0));
    assert_eq!(run_ctx("str(a),strcmp(txn.host)", &ctx), int(-1));
    assert_eq!(run_ctx("str(z),strcmp(txn.host)", &ctx), int(1));
    assert_eq!(run_ctx("str(example.com),secure_memcmp(txn.host)", &ctx), Some(Sample::Bool(true)));
    assert_eq!(run_ctx("str(example.co),secure_memcmp(txn.host)", &ctx), Some(Sample::Bool(false)));
    assert_eq!(run_ctx("str(example.comx),secure_memcmp(txn.host)", &ctx), Some(Sample::Bool(false)));
}

#[test]
fn concat_and_add_item() {
    let mut ctx = TestCtx::default();
    ctx.vars.push(("sess.ip".to_owned(), Sample::Str(Cow::Owned(b"192.0.2.1".to_vec()))));
    assert_eq!(run_ctx("str(),concat(<ip=,sess.ip,>)", &ctx), st("<ip=192.0.2.1>"));
    assert_eq!(run_ctx("str(),concat('addr=(',txn.nope,')')", &ctx), st("addr=()"));
    let v = run_ctx("str(a),add_item(\",\",sess.ip)", &ctx);
    assert_eq!(v, st("a,192.0.2.1"));
    let v = run_ctx("str(),add_item(\",\",sess.ip,\"(site1)\")", &ctx);
    assert_eq!(v, st("192.0.2.1(site1)"), "no leading delimiter on an empty sample");
    let v = run_ctx("str(a),add_item(\",\",txn.nope)", &ctx);
    assert_eq!(v, st("a"), "a missing variable adds nothing and no delimiter");
}

// --- Binary --------------------------------------------------------------------------------------

#[test]
fn hex_and_base64() {
    check("bin(0102ff),hex", st("0102ff"));
    check("bin(0017),hex,hex2i", int(23));
    check("bin(zz),hex", None);
    check("str(zz),hex2i", None);
    check("str(Hello),base64", st("SGVsbG8="));
    check("str(SGVsbG8=),b64dec,hex", st("48656c6c6f"));
    check("str(SGVsbG8=),b64dec", bin(b"Hello"));
    check("str(eyJhbGciOiJIUzI1NiJ9),ub64dec", st("{\"alg\":\"HS256\"}"));
}

#[test]
fn be2dec_examples() {
    check("bin(01020304050607),be2dec(:,2)", st("258:772:1286:7"));
    check("bin(01020304050607),be2dec(-,2,1)", st("258-772-1286"));
    check("bin(01020304050607),be2dec(,2,1)", st("2587721286"));
    check("bin(7f000001),be2dec(.,1)", st("127.0.0.1"));
    check("bin(01020304050607),be2dec(:,0)", None);
}

#[test]
fn le2dec_examples() {
    // The doc lists 513:1284:2055:7, but [03,04] little-endian is 1027 and [05,06] is 1541; the
    // doc's second and third values need bytes 04 05 and 07 08. The computed values are used.
    check("bin(01020304050607),le2dec(:,2)", st("513:1027:1541:7"));
    check("bin(01020304050607),le2dec(-,2,1)", st("513-1027-1541"));
    check("bin(01020304050607),le2dec(,2,1)", st("51310271541"));
    check("bin(7f000001),le2dec(.,1)", st("127.0.0.1"));
}

#[test]
fn be2hex_examples() {
    check("bin(01020304050607),be2hex", st("01020304050607"));
    check("bin(01020304050607),be2hex(:,2)", st("0102:0304:0506:07"));
    check("bin(01020304050607),be2hex(--,2,1)", st("0102--0304--0506"));
    check("bin(0102030405060708),be2hex(,3,1)", st("010203040506"));
}

#[test]
fn be_sort_examples() {
    check("bin(0302000104),be_sort(1)", bin(&[0, 1, 2, 3, 4]));
    check("bin(1302130113031304),be_sort(2)", bin(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0x13, 0x04]));
    check("bin(010203),be_sort(2)", None);
}

#[test]
fn bytes_examples() {
    check("str(012345),bytes(0)", bin(b"012345"));
    check("str(012345),bytes(1,3)", bin(b"123"));
    check("str(012345),bytes(6)", bin(b""));
    check("str(012345),bytes(-1)", bin(b""));
    check("str(012345),bytes(1,-1)", bin(b""));
}

#[test]
fn base2_and_hex2i() {
    check("str(AB),base2", st("0100000101000010"));
}

// --- Hashes and digests ----------------------------------------------------------------------------

#[test]
fn digests_match_published_vectors() {
    check("str(abc),sha1,hex", st("a9993e364706816aba3e25717850c26c9cd0d89d"));
    check("str(abc),sha2,hex", st("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    check("str(abc),digest(sha256),hex", st("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    assert!(set().expr("str(a),sha2(224)").is_err());
    assert!(set().expr("str(a),digest(md5)").is_err());
}

#[test]
fn hmac_sha256_published_vector() {
    // key "key" is "a2V5" in base64; the RFC-style test vector for the fox sentence.
    check(
        "str(The quick brown fox jumps over the lazy dog),hmac(sha256,a2V5),hex",
        st("f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"),
    );
    assert!(set().expr("str(a),hmac(sha256,!!!)").is_err(), "key must be base64");
}

#[test]
fn crc_and_simple_hashes() {
    // CRC-32 and CRC-32C check values for "123456789".
    check("str(123456789),crc32", int(0xCBF4_3926));
    check("str(123456789),crc32c", int(0xE306_9283));
    // djb2("a") = 5381*33 + 97; sdbm("a") = 97.
    check("str(a),djb2", int(177_670));
    check("str(a),sdbm", int(97));
    assert!(set().expr("str(a),crc32(1)").is_err(), "avalanche is not implemented");
}

#[test]
fn xxhash_published_vectors() {
    check("str(abc),xxh32", int(0x32D1_53FF));
    check("str(abc),xxh64", int(0x44BC_2CF5_AD77_0999));
    check("str(),xxh32", int(0x02CC_5D05));
    check("str(),xxh64", int(0xEF46_DB37_51D8_E999u64 as i64));
}

// --- IP and host ---------------------------------------------------------------------------------

#[test]
fn ipmask_examples() {
    check("ip(192.168.1.10),ipmask(24)", Some(Sample::Ip("192.168.1.0".parse().unwrap())));
    check("ip(192.168.1.10),ipmask(255.255.255.0)", Some(Sample::Ip("192.168.1.0".parse().unwrap())));
    check(
        "ip(2001:db8:1234:5678:9abc::1),ipmask(24,64)",
        Some(Sample::Ip("2001:db8:1234:5678::".parse().unwrap())),
    );
    check("ip(2001:db8::1),ipmask(24)", None);
}

#[test]
fn host_only_and_port_only() {
    check("str(Example.com:8080),host_only", st("example.com"));
    check("str(Example.com:8080),port_only", int(8080));
    check("str(Example.com),port_only", int(0));
    check("str([::1]:80),host_only", st("[::1]"));
    check("str([::1]:80),port_only", int(80));
    check("str([::1]),port_only", int(0));
    check("str(127.0.0.1),host_only", st("127.0.0.1"));
}

#[test]
fn language_picks_by_q_factor() {
    // "this configuration switches to the backend matching a given language"
    check(r#"str("fr-CH, fr;q=0.9, en;q=0.8"),language(es;fr;en)"#, st("fr"));
    check(r#"str("de, en;q=0.5"),language(es;fr;en)"#, st("en"));
    check(r#"str("de, it"),language(es;fr;en)"#, None);
    check(r#"str("de, it"),language(es;fr;en,xx)"#, st("xx"));
    check(r#"str("en;q=0, fr;q=0.1"),language(es;fr;en)"#, st("fr"));
    check(r#"str("en-US,en;q=0.9"),language(en-US;es)"#, st("en-US"));
}

// --- Time ----------------------------------------------------------------------------------------

#[test]
fn utime_examples() {
    // "Emit two colons, one with the UTC time": 20140710162350 for 2014-07-10 16:23:50 UTC.
    check("int(1405009430),utime(%Y%m%d%H%M%S)", st("20140710162350"));
    check("int(1405009430),utime(%Y%m%d%H%M%S,3600)", st("20140710172350"));
    check("int(1405009430),utime(%z %Z)", st("+0000 UTC"));
    check("int(1405009430),utime(%Y/%m/%d/%H:%M:%S.%6N)", st("2014/07/10/16:23:50.000000"));
    // An unknown specifier is a configuration error only when chrono cannot render it.
}

#[test]
fn ms_and_us_utime() {
    check("int(1405009430123),ms_utime(%S.%3N)", st("50.123"));
    check("int(1405009430123456),us_utime(%S.%6N)", st("50.123456"));
    check("int(1405009430123456),us_utime(%S.%N)", st("50.123456000"));
}

#[test]
fn http_date_and_date() {
    check("int(0),http_date", st("Thu, 01 Jan 1970 00:00:00 GMT"));
    check("int(784111777),http_date", st("Sun, 06 Nov 1994 08:49:37 GMT"));
    check("int(784111777),http_date(60)", st("Sun, 06 Nov 1994 08:50:37 GMT"));
    check("int(784111777000),http_date(0,ms)", st("Sun, 06 Nov 1994 08:49:37 GMT"));
    // The three HTTP date formats (RFC 9110 section 5.6.7).
    check(r#"str("Sun, 06 Nov 1994 08:49:37 GMT"),date"#, int(784_111_777));
    check(r#"str("Sunday, 06-Nov-94 08:49:37 GMT"),date"#, int(784_111_777));
    check("str(Sun Nov  6 08:49:37 1994),date", int(784_111_777));
    check("str(not a date),date", None);
}

#[test]
fn iif_on_a_boolean() {
    check("int(1),bool,iif(https,http)", st("https"));
    check("int(0),bool,iif(https,http)", st("http"));
}

// --- JSON ----------------------------------------------------------------------------------------

#[test]
fn json_escape_examples() {
    // The doc's example: `"Very \"Ugly\" UA 1/2"` logs as `Very \"Ugly\" UA 1\/2`.
    check(r#"str("Very \"Ugly\" UA 1/2"),json(utf8s)"#, st(r#"Very \"Ugly\" UA 1\/2"#));
    check(r"str(a\tb),json", st(r"a\tb"));
    check(r"str(é),json", st(r"\u00e9"));
    check(r"str(é),json(ascii)", st(r"\u00c3\u00a9"));
}

#[test]
fn json_strict_and_silent_decoders() {
    // Raw bytes come from bin(...): \xNN is not decoded in a converter argument.
    // Invalid UTF-8 (0x80 is a lone continuation byte): strict fails, silent removes it.
    check("bin(618062),json(utf8s)", st("ab"));
    check("bin(618062),json(utf8)", None);
    check("bin(618062),json(ascii)", st(r"a\u0080b"));
    // Overlong '/' (C0 AF): strict fails, the permissive decoders accept it as '/'.
    check("bin(61c0af62),json(utf8)", None);
    check("bin(61c0af62),json(utf8p)", st(r"a\/b"));
    check("bin(61c0af62),json(utf8ps)", st(r"a\/b"));
    check("bin(61c0af62),json(utf8s)", st("ab"));
    // A valid three-byte sequence: the euro sign.
    check("bin(61e282ac62),json(utf8)", st(r"a\u20acb"));
    // Control characters use the short escapes or \u00XX.
    check("bin(0109),json", st(r"\u0001\t"));
}

#[test]
fn json_query_examples() {
    let doc = |text: &str| -> TestCtx {
        let mut c = TestCtx::default();
        c.vars.push(("txn.doc".to_owned(), Sample::Str(Cow::Owned(text.as_bytes().to_vec()))));
        c
    };
    // "{"integer":4}" => 5 with the add(1) step.
    assert_eq!(run_ctx(r#"var(txn.doc),json_query('$.integer','int'),add(1)"#, &doc(r#"{"integer":4}"#)), int(5));
    // {"my.key":"myvalue"} => myvalue (the escaped dot selects the key with a dot).
    assert_eq!(run_ctx(r#"var(txn.doc),json_query('$.my\.key')"#, &doc(r#"{"my.key":"myvalue"}"#)), st("myvalue"));
    // {"boolean-false":false} => 0
    assert_eq!(run_ctx(r#"var(txn.doc),json_query('$.boolean-false')"#, &doc(r#"{"boolean-false":false}"#)), st("0"));
    // Arrays come back as JSON text.
    assert_eq!(
        run_ctx(r#"var(txn.doc),json_query('$.roles')"#, &doc(r#"{"roles":["manage-account","view-profile"]}"#)),
        st(r#"["manage-account","view-profile"]"#)
    );
    assert_eq!(run_ctx(r#"var(txn.doc),json_query('$.a.b[1]')"#, &doc(r#"{"a":{"b":[1,2]}}"#)), st("2"));
    assert_eq!(run_ctx(r#"var(txn.doc),json_query('$.nope')"#, &doc(r#"{"a":1}"#)), None);
    assert_eq!(run_ctx(r#"var(txn.doc),json_query('$.s','int')"#, &doc(r#"{"s":"x"}"#)), None);
    assert!(set().expr("str(x),json_query('$..a')").is_err(), "recursive descent is rejected");
    assert!(set().expr("str(x),json_query('$.*')").is_err(), "wildcards are rejected");
}

#[test]
fn jwt_queries() {
    // header {"alg":"HS256"} and payload {"iss":"me"} in base64url, unpadded.
    let token = "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJtZSJ9.sig";
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.t".to_owned(), Sample::Str(Cow::Owned(token.as_bytes().to_vec()))));
    assert_eq!(run_ctx("var(txn.t),jwt_header_query('$.alg')", &ctx), st("HS256"));
    assert_eq!(run_ctx("var(txn.t),jwt_payload_query('$.iss')", &ctx), st("me"));
    assert_eq!(run_ctx("var(txn.t),jwt_payload_query", &ctx), st(r#"{"iss":"me"}"#));
    assert_eq!(run_ctx("var(txn.t),word(2,.),ub64dec,json_query('$.iss')", &ctx), st("me"));
}

// --- Maps ----------------------------------------------------------------------------------------

fn write_map(name: &str, text: &str) {
    std::fs::write(temp_dir().join(name), text).expect("write map");
}

#[test]
fn map_str_and_default() {
    write_map(
        "hosts.map",
        "# comment\n\n   example.com   app1\nexample.org app2  \n",
    );
    // The input comes from a variable.
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.h".to_owned(), Sample::Str(Cow::Owned(b"example.com".to_vec()))));
    let mut ctx2 = TestCtx::default();
    ctx2.vars.push(("txn.h".to_owned(), Sample::Str(Cow::Owned(b"nope.test".to_vec()))));
    assert_eq!(run_ctx("var(txn.h),map(hosts.map)", &ctx), st("app1"));
    assert_eq!(run_ctx("var(txn.h),map(hosts.map,dflt)", &ctx2), st("dflt"));
    assert_eq!(run_ctx("var(txn.h),map(hosts.map)", &ctx2), None, "no default: the lookup fails");
    assert_eq!(run_ctx("var(txn.h),map_str_key(hosts.map)", &ctx), st("example.com"));
    assert_eq!(run_ctx("var(txn.h),map_str_int(hosts.map,7)", &ctx2), int(7));
}

#[test]
fn map_beg_picks_the_longest_prefix() {
    write_map("prefix.map", "/api app-api\n/api/v2 app-v2\n/ app-root\n");
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.p".to_owned(), Sample::Str(Cow::Owned(b"/api/v2/users".to_vec()))));
    assert_eq!(run_ctx("var(txn.p),map_beg(prefix.map)", &ctx), st("app-v2"));
    ctx.vars[0].1 = Sample::Str(Cow::Owned(b"/apix".to_vec()));
    assert_eq!(run_ctx("var(txn.p),map_beg(prefix.map)", &ctx), st("app-api"));
}

#[test]
fn map_end_and_dom_and_dir() {
    write_map("suffix.map", ".png image\n.gif image2\n");
    write_map("domains.map", "example.com site\n");
    write_map("dirs.map", "/images pics\n");
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.f".to_owned(), Sample::Str(Cow::Owned(b"/a/logo.png".to_vec()))));
    assert_eq!(run_ctx("var(txn.f),map_end(suffix.map)", &ctx), st("image"));
    ctx.vars[0].1 = Sample::Str(Cow::Owned(b"http://www.example.com:80/x".to_vec()));
    assert_eq!(run_ctx("var(txn.f),map_dom(domains.map)", &ctx), st("site"));
    ctx.vars[0].1 = Sample::Str(Cow::Owned(b"/images/a.jpg".to_vec()));
    assert_eq!(run_ctx("var(txn.f),map_dir(dirs.map)", &ctx), st("pics"));
    ctx.vars[0].1 = Sample::Str(Cow::Owned(b"/imagesx/a.jpg".to_vec()));
    assert_eq!(run_ctx("var(txn.f),map_dir(dirs.map,none)", &ctx), st("none"));
}

#[test]
fn map_sub_and_reg() {
    write_map("subs.map", "needle found\n");
    write_map("regs.map", "^a[0-9]+$ numbered\n");
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.s".to_owned(), Sample::Str(Cow::Owned(b"xxneedlexx".to_vec()))));
    assert_eq!(run_ctx("var(txn.s),map_sub(subs.map)", &ctx), st("found"));
    ctx.vars[0].1 = Sample::Str(Cow::Owned(b"a42".to_vec()));
    assert_eq!(run_ctx("var(txn.s),map_reg(regs.map)", &ctx), st("numbered"));
}

#[test]
fn map_int_and_ip_outputs() {
    write_map("ints.map", "200 ok\n404 missing\n");
    write_map("nets.map", "2.22.246.0/23 United-Kingdom\n10.0.0.0/8 private\n10.1.0.0/16 narrow\n");
    write_map("codes.map", "200 10\n404 twenty\n");
    assert_eq!(run("int(404),map_int(ints.map)"), st("missing"));
    assert_eq!(run("int(500),map_int(ints.map,unknown)"), st("unknown"));
    assert_eq!(run("int(200),map_int_int(codes.map)"), int(10));
    assert_eq!(run("int(404),map_int_int(codes.map)"), None, "not an integer value");
    assert_eq!(run("int(404),map_int_key(ints.map)"), st("404"));
    assert_eq!(run("ip(10.1.2.3),map_ip(nets.map)"), st("narrow"), "most specific network wins");
    assert_eq!(run("ip(2.22.248.1),map_ip(nets.map)"), None);
    assert_eq!(run("ip(2.22.247.1),map_ip(nets.map)"), st("United-Kingdom"), "2.22.246.0/23 covers .246 and .247");
    assert_eq!(run("ip(10.9.9.9),map_ip_key(nets.map)"), st("10.0.0.0/8"));
    assert!(set().expr("ip(10.9.9.9),map_ip_int(codes.map)").is_err(), "keys are not addresses");
    write_map("ipvals.map", "10.0.0.0/8 10.1.1.1\n");
    assert_eq!(run("ip(10.9.9.9),map_ip_ip(ipvals.map)"), Some(Sample::Ip("10.1.1.1".parse().unwrap())));
}

#[test]
fn map_file_errors() {
    let s = set();
    let e = s.expr("str(a),map(no-such-file.map)").unwrap_err();
    assert!(e.message.contains("no-such-file.map"), "{e}");
    assert!(s.expr("str(a),map_int(ints.map,x,y)").is_err(), "too many arguments");
    // An optional file that does not exist is an empty map.
    assert_eq!(run("str(a),map(opt@absent-file.map,dflt)"), st("dflt"));
}

#[test]
fn unknown_converter_is_rejected() {
    assert!(set().expr("str(a),frobnicate").unwrap_err().message.contains("unknown converter"));
}

/// Every converter in the 7.3.1 table is either implemented or listed as not implemented, and no
/// listed name is also implemented.
#[test]
fn every_documented_converter_is_accounted_for() {
    use uniproxy_acl::conv::{NOT_IMPLEMENTED, lookup};
    let doc = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../reference/haproxy/doc/configuration.txt"));
    let Ok(doc) = doc else {
        eprintln!("reference documentation not present; skipping");
        return;
    };
    let lines: Vec<&str> = doc.lines().collect();
    let table = &lines[22311..22498];
    let mut documented: Vec<String> = Vec::new();
    for line in table {
        if line.starts_with(' ') || line.starts_with("--") || line.starts_with('+') || line.is_empty() {
            continue;
        }
        if let Some(name) = line.split(|c: char| c == '(' || c.is_whitespace()).next()
            && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        {
            documented.push(name.to_owned());
        }
    }
    documented.sort();
    documented.dedup();
    assert!(documented.len() > 150, "table parsed: {}", documented.len());
    let listed: Vec<&str> = NOT_IMPLEMENTED.iter().map(|e| e.split(':').next().unwrap_or("")).collect();
    for name in &documented {
        let implemented = lookup(name).is_some();
        let is_listed = listed.contains(&name.as_str());
        assert!(implemented ^ is_listed, "{name}: implemented={implemented} listed={is_listed}");
    }
    for entry in NOT_IMPLEMENTED {
        let (name, reason) = entry.split_once(':').expect("name:reason");
        assert!(!reason.is_empty() && !reason.contains(' '), "{entry}: reason is one word");
        assert!(lookup(name).is_none(), "{name} is implemented but listed");
    }
}
