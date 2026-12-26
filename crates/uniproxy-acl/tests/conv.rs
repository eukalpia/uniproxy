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
fn field_negative_count_is_a_configuration_error() {
    assert!(set().expr("str(a_b_c),field(1,_,-1)").is_err());
    assert!(set().expr("str(a_b_c),word(1,_,-1)").is_err());
}

/// The count and the index can come from a variable, so the converter must not trust them:
/// a count below zero or one that overflows the index arithmetic gives no value, never a panic.
#[test]
fn field_and_word_with_hostile_runtime_counts_return_none() {
    for (index, count) in [
        (3, i64::MIN),
        (3, -1),
        (1, -1),
        (-1, -5),
        (-1, i64::MIN),
        (-3, i64::MIN),
        (2, i64::MAX),
        (-2, i64::MAX),
        (i64::MIN, 1),
        (i64::MAX, 0),
    ] {
        let mut ctx = TestCtx::default();
        ctx.vars.push(("txn.c".to_owned(), Sample::Int(count)));
        ctx.vars.push(("txn.i".to_owned(), Sample::Int(index)));
        for verb in ["field", "word"] {
            let by_literal = format!("str(a_b_c),{verb}({index},_,{count})");
            if count >= 0 {
                let _ = run_ctx(&by_literal, &ctx);
            } else {
                assert!(set().expr(&by_literal).is_err(), "{by_literal}");
            }
            let by_var = format!("str(a_b_c),{verb}(txn.i,_,txn.c)");
            let got = run_ctx(&by_var, &ctx);
            if count < 0 {
                assert_eq!(got, None, "{by_var} with index {index}");
            }
        }
    }
}

#[test]
fn field_count_larger_than_the_rest_takes_what_is_left() {
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.c".to_owned(), Sample::Int(i64::MAX)));
    assert_eq!(run_ctx("str(a_b_c),field(2,_,txn.c)", &ctx), st("b_c"));
    assert_eq!(run_ctx("str(a_b_c),field(-2,_,txn.c)", &ctx), st("a_b"));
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
    check("bin(0102ff),hex", st("0102FF"));
    check("bin(0017),hex,hex2i", int(23));
    check("bin(zz),hex", None);
    check("str(zz),hex2i", None);
    check("str(Hello),base64", st("SGVsbG8="));
    check("str(SGVsbG8=),b64dec,hex", st("48656C6C6F"));
    check("str(SGVsbG8=),b64dec", bin(b"Hello"));
    // One character is not enough for a byte, whatever stands after it.
    for bad in ["A===", "SGVsA===", "====", "=AAA", "A=AA", "AA=A"] {
        check(&format!("str('{bad}'),b64dec"), None);
    }
    // ub64dec yields binary (sample.c declares SMP_T_BIN as its output).
    check("str(eyJhbGciOiJIUzI1NiJ9),ub64dec", bin(b"{\"alg\":\"HS256\"}"));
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
    check("bin(0abc),be2hex(-,1)", st("0A-BC"));
    check("bin(0abc),be2hex(-,3)", st("0ABC"));
    check("bin(0abc),be2hex(-,3,1)", st(""));
    check("bin(0abc),be2hex(-,2,1)", st("0ABC"));
    check("bin(0abc),be2hex(,1)", st("0ABC"));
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
    check("str(abc),sha1,hex", st("A9993E364706816ABA3E25717850C26C9CD0D89D"));
    check("str(abc),sha2,hex", st("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"));
    check("str(abc),digest(sha256),hex", st("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"));
    assert!(set().expr("str(a),sha2(224)").is_err());
    assert!(set().expr("str(a),digest(md5)").is_err());
}

#[test]
fn hmac_sha256_published_vector() {
    // key "key" is "a2V5" in base64; the RFC-style test vector for the fox sentence.
    check(
        "str(The quick brown fox jumps over the lazy dog),hmac(sha256,a2V5),hex",
        st("F7BC83F430538424B13298E6AA6FB143EF4D59A14946175997479DBC2D1A3CD8"),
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
    // The port is what follows the last colon, and all before it is the host.
    check("str([::1].Example.com),host_only", st("[::1].example.com"));
    check("str([::1].Example.com),port_only", int(0));
    check("str([::1].Example.com:80),host_only", st("[::1].example.com"));
    check("str([::1].Example.com:80),port_only", int(80));
    check("str(example.com:x]),host_only", st("example.com:x]"));
    check("str(2001:db8::1),host_only", st("2001:db8::1"));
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
    // A quality is a number of thousandths, as http_parse_qvalue reads it: "NaN" is no number,
    // and reads as 1 like any other text there.
    check(r#"str("fr;q=0.5, en;q=NaN"),language(fr;en)"#, st("en"));
    check(r#"str("fr;q=0.5, en;q=inf"),language(fr;en)"#, st("en"));
}

// --- Time ----------------------------------------------------------------------------------------

#[test]
fn utime_examples() {
    // "Emit two colons, one with the UTC time": 20140710162350 for 2014-07-10 16:23:50 UTC.
    check("int(1405009430),utime(%Y%m%d%H%M%S)", st("20140710162350"));
    check("int(1405009430),utime(%Y%m%d%H%M%S,3600)", st("20140710172350"));
    check("int(1405009430),utime(%z %Z)", st("+0000 UTC"));
    check("int(1405009430),utime(%Y/%m/%d/%H:%M:%S.%6N)", st("2014/07/10/16:23:50.000000"));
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

/// A client chooses the document: nesting must end in "no sample", not in a stack overflow
/// that takes the whole process down (RUSTSEC-2026-0650). On half a worker's stack.
#[test]
fn deeply_nested_json_is_refused_without_exhausting_the_stack() {
    std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(|| {
            for (open, close) in [("[", "]"), ("{\"a\":", "}"), ("[{\"a\":", "}]")] {
                for depth in [200, 100_000] {
                    let text = format!("{}1{}", open.repeat(depth), close.repeat(depth));
                    for expr in ["json_query('$.a')", "json_query('$.a','int')", "jwt_payload_query('$.a')"] {
                        let doc = if expr.starts_with("jwt") { format!("x.{}.y", run_b64(&text)) } else { text.clone() };
                        let mut c = TestCtx::default();
                        c.vars.push(("txn.doc".to_owned(), Sample::Str(Cow::Owned(doc.into_bytes()))));
                        assert_eq!(run_ctx(&format!("var(txn.doc),{expr}"), &c), None, "{open} x{depth} {expr}");
                    }
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// `text` in unpadded base64url, by the converter under test.
fn run_b64(text: &str) -> String {
    let mut c = TestCtx::default();
    c.vars.push(("txn.v".to_owned(), Sample::Str(Cow::Owned(text.as_bytes().to_vec()))));
    match run_ctx("var(txn.v),ub64enc", &c) {
        Some(Sample::Str(s)) => String::from_utf8(s.into_owned()).unwrap(),
        other => panic!("ub64enc gave {other:?}"),
    }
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

/// `map_regm`: the first regex of the file that matches gives the value, with `\0` to `\9`
/// replaced by the groups of the match, as `exp_replace` does it: `\xHH` is a byte, and any other
/// character after a backslash is itself. Other bytes, `$` among them, are copied as they are.
#[test]
fn map_regm_expands_the_groups_of_the_first_match() {
    write_map("regm.map", "^([a-z]+)([0-9]+)$ word-\\1-num-\\2\n^(.*)$ any-\\1-$1-\\9\n");
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.r".to_owned(), Sample::Str(Cow::Owned(b"abc42".to_vec()))));
    assert_eq!(run_ctx("var(txn.r),map_regm(regm.map)", &ctx), st("word-abc-num-42"));
    ctx.vars[0].1 = Sample::Str(Cow::Owned(b"X!".to_vec()));
    assert_eq!(run_ctx("var(txn.r),map_regm(regm.map)", &ctx), st("any-X!-$1-"), "a group that does not exist is empty");
    ctx.vars[0].1 = Sample::Str(Cow::Owned(b"x".to_vec()));
    assert_eq!(run_ctx("var(txn.r),map_regm(regm.map)", &ctx), st("any-x-$1-"), "the second line when the first does not match");
    write_map("regm3.map", "^a$ \\x41\\\\\\.\\0\n^b$ b\\\n^c$ c\\x4\n");
    assert_eq!(run("str(a),map_regm(regm3.map)"), st("A\\.a"));
    assert_eq!((run("str(b),map_regm(regm3.map)"), run("str(c),map_regm(regm3.map)")), (None, None), "cut in the middle");
}

/// What a client sends is put into the result as often as the replacement says: that has an end.
#[test]
fn a_result_that_grows_without_measure_is_no_result() {
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.r".to_owned(), Sample::Str(Cow::Owned(vec![b'a'; 16 * 1024]))));
    let refs = |n: usize| "\\0".repeat(n);
    write_map("regm-large.map", &format!("^a+$ {}\n", refs(8192)));
    write_map("regm-fits.map", &format!("^a+$ {}\n", refs(8)));
    let grows = |expr: &str| assert!(run_ctx(expr, &ctx).is_none(), "{}", &expr[..30]);
    grows("var(txn.r),map_regm(regm-large.map)");
    assert_eq!(run_ctx("var(txn.r),map_regm(regm-fits.map),length", &ctx), int(8 * 16 * 1024));
    grows(&format!("var(txn.r),regsub('^a+$','{}')", refs(4096)));
    grows(&format!("var(txn.r),regsub(a,{},g)", "b".repeat(100)));
    // A page whose every byte becomes an entity is honest.
    assert_eq!(run_ctx("var(txn.r),regsub(a,'&quot;',g),length", &ctx), int(6 * 16 * 1024));
    assert_eq!(run_ctx("var(txn.r),regsub(a,'b'),length", &ctx), int(16 * 1024));
}

#[test]
fn map_regm_without_match_takes_the_default_or_fails() {
    write_map("regm2.map", "^a(b)$ \\1\n");
    let ctx = TestCtx::default();
    let mut c = ctx.clone();
    c.vars.push(("txn.r".to_owned(), Sample::Str(Cow::Owned(b"zz".to_vec()))));
    assert_eq!(run_ctx("var(txn.r),map_regm(regm2.map)", &c), None, "no default: the lookup fails");
    assert_eq!(run_ctx("var(txn.r),map_regm(regm2.map,dflt)", &c), st("dflt"));
    assert_eq!(run_ctx("str(),map_regm(regm2.map,dflt)", &ctx), st("dflt"), "empty input");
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

// --- Hash avalanche, WT6, XXH3 and seeds (batch 2) ---------------------------------------------

/// Vectors computed by compiling HAProxy's own C code with `cc`: `hash_wt6` (src/hash.c),
/// `__full_hash` (include/haproxy/intops.h) and the bundled `XXH32`, `XXH64`,
/// `XXH3_64bits_withSeed` (include/import/xxhash.h, XXH_IMPLEMENTATION). The 64-bit XXH values
/// are cast to signed, as sample.c does.
#[test]
fn wt6_matches_the_haproxy_hash() {
    check("str(),wt6", int(4_187_620_192));
    check("str(a),wt6", int(1_900_802_597));
    check("str(abc),wt6", int(2_483_038_440));
    check("str(123456789),wt6", int(2_225_171_485));
    check("str(hello world),wt6", int(1_866_899_626));
    check("str(hello world),wt6(0)", int(1_866_899_626));
    check("str(abc),wt6(1)", int(266_135_527));
    check("str(hello world),wt6(1)", int(2_174_767_729));
    assert!(set().expr("str(a),wt6(txn.x)").is_err(), "the avalanche argument is an integer");
}

#[test]
fn avalanche_argument_applies_full_hash() {
    check("str(123456789),crc32", int(0xCBF4_3926));
    check("str(123456789),crc32(1)", int(1_130_417_534));
    check("str(a),djb2(1)", int(3_548_763_807));
    check("str(a),sdbm(1)", int(1_830_748_055));
    check("str(a),sdbm(-5)", int(1_830_748_055));
}

#[test]
fn xxh_seed_is_truncated_like_haproxy() {
    // An unsigned int seed: -1 is 0xFFFFFFFF, and 2^32 + 7 is 7.
    check("str(abc),xxh32(-1)", int(2_989_167_648));
    check("str(abc),xxh32(4294967303)", int(1_473_238_068));
    check("str(abc),xxh64(-1)", int(2_895_935_887_265_243_510));
}

#[test]
fn xxh3_published_and_seeded_vectors() {
    check("str(),xxh3", int(3_244_421_341_483_603_138));
    check("str(abc),xxh3", int(8_696_274_497_037_089_104));
    check("str(abc),xxh3(-1)", int(2_962_310_483_463_817_673));
    // The 64-bit value is stored as a signed integer.
    check("str(a),xxh3(7)", int(11_445_204_161_929_584_788u64 as i64));
}

// --- tr and has_ctl (batch 2) -------------------------------------------------------------------

#[test]
fn tr_examples_from_the_doc() {
    // The converter takes a binary input (its declared input type), so the output is binary too.
    check(r"str(hello),tr('a-z','A-Z')", bin("HELLO".as_bytes()));
    check(r"str(ab-cd_e),tr(-c,'[:alnum:]',_)", bin("ab_cd_e".as_bytes()));
    check(r"str(a1 b-2),tr(-dc,'[:digit:] ')", bin("1 2".as_bytes()));
    check(r"str(abc1),tr('[:lower:]','[:upper:]')", bin("ABC1".as_bytes()));
}

#[test]
fn tr_flags_and_sets() {
    check("str(banana),tr(-d,a)", bin("bnn".as_bytes()));
    check("str(abcd),tr(ab,x)", bin("xxcd".as_bytes()));
    check("str(a),tr(aa,xy)", bin("y".as_bytes()));
    check("str(abc),tr(-c,a,x)", bin("axx".as_bytes()));
    check("bin(616263),tr(ab,AB)", bin(b"ABc"));
    check("str(a-b),tr(\\-,+)", bin("a+b".as_bytes()));
    assert!(set().expr("str(a),tr(-x,a,b)").is_err(), "invalid flag");
    assert!(set().expr("str(a),tr(z-a,b)").is_err(), "reverse range");
    assert!(set().expr("str(a),tr(a)").is_err(), "replacement set required");
    assert!(set().expr("str(a),tr(-d,a,b)").is_err(), "no replacement set with d");
    assert!(set().expr("str(a),tr(a,b,c)").is_err(), "too many sets");
    assert!(set().expr("str(a),tr(a,[:nope:])").is_err(), "unknown class");
}

#[test]
fn has_ctl_masks() {
    check("bin(616263),has_ctl", Some(Sample::Bool(false)));
    check("bin(0d),has_ctl", Some(Sample::Bool(true)));
    check("bin(09),has_ctl", Some(Sample::Bool(false)));
    check("bin(09),has_ctl(any)", Some(Sample::Bool(true)));
    check("bin(7f),has_ctl", Some(Sample::Bool(true)));
    check("bin(0a),has_ctl(http)", Some(Sample::Bool(true)));
    check("bin(09),has_ctl(http)", Some(Sample::Bool(false)));
    check("bin(00),has_ctl(http)", Some(Sample::Bool(true)));
    check("bin(0d),has_ctl(0x100002401)", Some(Sample::Bool(true)));
    check("bin(7f),has_ctl(0x2401)", Some(Sample::Bool(false)));
    check("bin(7f),has_ctl(0x100000000)", Some(Sample::Bool(true)));
    check("str(),has_ctl", Some(Sample::Bool(false)));
    assert!(set().expr("str(a),has_ctl(0x200000000)").is_err(), "bit 33 is not a control char");
    assert!(set().expr("str(a),has_ctl(zz)").is_err(), "not a number");
}

// --- AES-GCM decryption (batch 2) ---------------------------------------------------------------

#[test]
fn aes_gcm_dec_published_vectors() {
    // McGrew and Viega, GCM test cases 2 (AES-128) and 14 (AES-256): zero key, zero nonce,
    // one zero block of plaintext.
    let zero_nonce = "AAAAAAAAAAAAAAAA";
    let key128 = "AAAAAAAAAAAAAAAAAAAAAA==";
    let tag128 = "q25H1CzsE731OmeyEle93w==";
    check(
        &format!("bin(0388dace60b6a392f328c2b971b2fe78),aes_gcm_dec(128,{zero_nonce},{key128},{tag128})"),
        bin(&[0u8; 16]),
    );
    let key256 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let tag256 = "0NHIp5mZa/AmW5i11Iq5GQ==";
    check(
        &format!("bin(cea7403d4d606b6e074ec5d3baf39d18),aes_gcm_dec(256,{zero_nonce},{key256},{tag256})"),
        bin(&[0u8; 16]),
    );
    // A tampered tag, a short tag, a nonce that is not 96 bits and a wrong AAD all give no value.
    check(
        &format!("bin(0388dace60b6a392f328c2b971b2fe78),aes_gcm_dec(128,{zero_nonce},{key128},r25H1CzsE731OmeyEle93w==)"),
        None,
    );
    check(
        &format!("bin(0388dace60b6a392f328c2b971b2fe78),aes_gcm_dec(128,{zero_nonce},{key128},q25H1CzsE731OmeyEle9)"),
        None,
    );
    check(
        &format!("bin(0388dace60b6a392f328c2b971b2fe78),aes_gcm_dec(128,AAAAAAAAAAAAAAA=,{key128},{tag128})"),
        None,
    );
    check(
        &format!("bin(0388dace60b6a392f328c2b971b2fe78),aes_gcm_dec(128,{zero_nonce},{key128},{tag128},AAAA)"),
        None,
    );
    // AES-192 is not in ring, and the key size is fixed by the first argument.
    assert!(set().expr(&format!("str(a),aes_gcm_dec(192,{zero_nonce},{key128},{tag128})")).is_err());
    assert!(set().expr(&format!("str(a),aes_gcm_dec(64,{zero_nonce},{key128},{tag128})")).is_err());
    assert!(set().expr(&format!("str(a),aes_gcm_dec(128,{zero_nonce},!!,{tag128})")).is_err(), "key must be base64");
}

// --- protobuf and ungrpc (batch 2) ---------------------------------------------------------------

/// Wire encodings written by hand from the protocol buffers encoding rules (the field keys are
/// `number << 3 | wire type`; see the protobuf encoding guide the doc links to).
#[test]
fn protobuf_fields_by_type() {
    // field 1: varint 150 (the encoding guide's example)
    check("bin(089601),protobuf(1)", bin(&[0x96, 0x01]));
    check("bin(089601),protobuf(1,uint32)", int(150));
    check("bin(089601),protobuf(1,int64)", int(150));
    // field 2: length-delimited "testing"
    check("bin(120774657374696e67),protobuf(2)", bin(b"testing"));
    // field 3 holds a message with field 1 = 150
    check("bin(1a03089601),protobuf(3.1,uint32)", int(150));
    check("bin(1a03089601),protobuf(3)", bin(&[0x08, 0x96, 0x01]));
    // field 5: fixed32 0x01020304 (little-endian on the wire), field 6: double 1.5
    check("bin(2d04030201),protobuf(5,fixed32)", int(0x0102_0304));
    check("bin(2dffffffff),protobuf(5,sfixed32)", int(-1));
    check("bin(2d04030201),protobuf(5)", bin(&[4, 3, 2, 1]));
    // A float is converted to an integer by truncation: this one is tiny, so 0.
    check("bin(2d04030201),protobuf(5,float)", int(0));
    check("bin(31000000000000f83f),protobuf(6,double)", int(1));
    // field 7: fixed64 0x0102030405060708
    check("bin(390807060504030201),protobuf(7,fixed64)", int(72_623_859_790_382_856));
    // field 8: zigzag sint32 3 is -2; sint64 1 is -1
    check("bin(4003),protobuf(8,sint32)", int(-2));
    check("bin(4001),protobuf(8,sint64)", int(-1));
    // field 9: an int32 of -1 is ten bytes on the wire, and an int64 of 0xff..ff is -1
    check("bin(48ffffffffffffffffff01),protobuf(9,int32)", int(-1));
    // field 10: bool
    check("bin(5001),protobuf(10,bool)", int(1));
    // Absent fields, a type that does not match the wire type, cut-off input, and an
    // intermediate step that is a scalar all give no value.
    check("bin(089601),protobuf(4)", None);
    check("bin(089601),protobuf(1,fixed32)", None);
    check("bin(0896),protobuf(1)", None);
    check("bin(1a03089601),protobuf(3.2,uint32)", None);
    check("bin(089601),protobuf(1.1)", None);
    check("str(),protobuf(1)", None);
    // Truncated payloads after a field tag and overflowing 10th-byte varints must fail, not fabricate 0.
    check("bin(08),protobuf(1,uint32)", None);
    check("bin(12),protobuf(2)", None);
    check("bin(08ffffffffffffffffff02),protobuf(1,uint64)", None);
}

#[test]
fn protobuf_configuration_errors() {
    assert!(set().expr("str(a),protobuf()").is_err(), "a field number is required");
    assert!(set().expr("str(a),protobuf(1.)").is_err(), "a dotted path must not end with a dot");
    assert!(set().expr("str(a),protobuf(a)").is_err(), "field numbers are decimal");
    assert!(set().expr("str(a),protobuf(1,string)").is_err(), "string is length-delimited, no type");
    assert!(set().expr("str(a),protobuf(1,frob)").unwrap_err().message.contains("Wrong protocol buffer type"));
}

#[test]
fn ungrpc_frames() {
    // One frame, then two frames: the first has no field 1, the second has 150.
    check("bin(0000000003089601),ungrpc(1,uint32)", int(150));
    check("bin(000000000210010000000003089601),ungrpc(1,uint32)", int(150));
    // A compressed frame is skipped; a frame with a bad flag or a length past the end stops.
    check("bin(01000000030896010000000003089601),ungrpc(1,uint32)", int(150));
    check("bin(0200000003089601),ungrpc(1,uint32)", None);
    check("bin(0000000009089601),ungrpc(1,uint32)", None);
    check("bin(0000000003089601),ungrpc(1)", bin(&[0x96, 0x01]));
    assert!(set().expr("str(a),ungrpc()").is_err());
    assert!(set().expr("str(a),ungrpc(1,frob)").is_err());
}

// --- Ethernet, IP and TCP header converters (src/net_helper.c) -----------------------------------

/// A TCP segment with MSS, NOP, window scale, SACK-permitted and timestamps (40 bytes), in an IPv4
/// packet (60 bytes); the IPv6 packet carries the same segment. The reference values were produced
/// by compiling HAProxy's net_helper.c functions with `cc` (see the tests' notes in the commit).
const IP4_PACKET: &str = "4510003c1c46400040060000c0000201c63364079c4000500102030400000000a0c2faf000000000020405b4010303070402080a0a0b0c0d00000000";
const TCP_SEGMENT: &str = "9c4000500102030400000000a0c2faf000000000020405b4010303070402080a0a0b0c0d00000000";
const IP6_PACKET: &str = "602800000028068020010db800000000000000000000000120010db80000000000000000000000029c4000500102030400000000a0c2faf000000000020405b4010303070402080a0a0b0c0d00000000";
const IP6_EXT_PACKET: &str = "602800000030008020010db800000000000000000000000120010db800000000000000000000000206000104000000009c4000500102030400000000a0c2faf000000000020405b4010303070402080a0a0b0c0d00000000";
const ETH_IP4: &str = "00112233445566778899aabb08004510003c1c46400040060000c0000201c63364079c4000500102030400000000a0c2faf000000000020405b4010303070402080a0a0b0c0d00000000";
const ETH_VLAN: &str = "00112233445566778899aabb8100006408004510003c1c46400040060000c0000201c63364079c4000500102030400000000a0c2faf000000000020405b4010303070402080a0a0b0c0d00000000";
const ETH_QINQ: &str = "00112233445566778899aabb810000078100006486dd602800000028068020010db800000000000000000000000120010db80000000000000000000000029c4000500102030400000000a0c2faf000000000020405b4010303070402080a0a0b0c0d00000000";
const ETH_IP6: &str = "00112233445566778899aabb86dd602800000028068020010db800000000000000000000000120010db80000000000000000000000029c4000500102030400000000a0c2faf000000000020405b4010303070402080a0a0b0c0d00000000";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

#[test]
fn ipv4_header_fields() {
    check(&format!("bin({IP4_PACKET}),ip.ver"), int(4));
    check(&format!("bin({IP4_PACKET}),ip.tos"), int(0x10));
    check(&format!("bin({IP4_PACKET}),ip.ttl"), int(64));
    check(&format!("bin({IP4_PACKET}),ip.proto"), int(6));
    check(&format!("bin({IP4_PACKET}),ip.df"), int(1));
    check(&format!("bin({IP4_PACKET}),ip.src"), Some(Sample::Ip("192.0.2.1".parse().unwrap())));
    check(&format!("bin({IP4_PACKET}),ip.dst"), Some(Sample::Ip("198.51.100.7".parse().unwrap())));
    check(&format!("bin({IP4_PACKET}),ip.hdr"), bin(&unhex(&IP4_PACKET[..40])));
    check(&format!("bin({IP4_PACKET}),ip.data"), bin(&unhex(TCP_SEGMENT)));
    // Too short for the fields it names.
    check("bin(45),ip.src", None);
    check("bin(4500),ip.ttl", None);
    check("str(),ip.ver", None);
}

#[test]
fn ip_fingerprint_modes() {
    // Byte 0 TOS, byte 1 flags, byte 2 header length and window scale, bytes 3-4 window,
    // bytes 5-6 MSS, byte 7 option presence; then the TTL, option kinds and source as the mode says.
    check(&format!("bin({IP4_PACKET}),ip.fp"), bin(&unhex("1053a8faf005b447")));
    check(&format!("bin({IP4_PACKET}),ip.fp(1)"), bin(&unhex("1053a8faf005b44740")));
    check(&format!("bin({IP4_PACKET}),ip.fp(2)"), bin(&unhex("1053a8faf005b4470201030408")));
    check(&format!("bin({IP4_PACKET}),ip.fp(4)"), bin(&unhex("1053a8faf005b447c0000201")));
    check(&format!("bin({IP4_PACKET}),ip.fp(7)"), bin(&unhex("1053a8faf005b447400201030408c0000201")));
    check(&format!("bin({IP6_PACKET}),ip.fp"), bin(&unhex("02e3a8faf005b447")));
    check(&format!("bin({IP6_PACKET}),ip.fp(7)"), bin(&unhex("02e3a8faf005b44780020103040820010db8000000000000000000000001")));
    // An extension header makes the IPv6 "ext" bit set and the TTL bucket 2 (128).
    check(&format!("bin({IP6_EXT_PACKET}),ip.fp"), bin(&unhex("02eba8faf005b447")));
    assert!(set().expr("str(a),ip.fp(txn.x)").is_err(), "the mode is a literal integer");
    check("bin(0100),ip.fp", None);
}

#[test]
fn ipv6_header_fields() {
    check(&format!("bin({IP6_PACKET}),ip.ver"), int(6));
    // The traffic class in IPv6 is the low 8 bits of the first 16 bits shifted right by 4.
    check(&format!("bin({IP6_PACKET}),ip.tos"), int(2));
    check(&format!("bin({IP6_PACKET}),ip.ttl"), int(128));
    check(&format!("bin({IP6_PACKET}),ip.proto"), int(6));
    check(&format!("bin({IP6_PACKET}),ip.df"), int(1));
    check(&format!("bin({IP6_PACKET}),ip.src"), Some(Sample::Ip("2001:db8::1".parse().unwrap())));
    check(&format!("bin({IP6_PACKET}),ip.dst"), Some(Sample::Ip("2001:db8::2".parse().unwrap())));
    // Extension headers: the protocol is the one after them, and ip.data starts at the TCP header.
    check(&format!("bin({IP6_EXT_PACKET}),ip.proto"), int(6));
    check(&format!("bin({IP6_EXT_PACKET}),ip.data"), bin(&unhex(TCP_SEGMENT)));
    check(&format!("bin({IP6_EXT_PACKET}),ip.hdr"), bin(&unhex(&IP6_EXT_PACKET[..96])));
    // IPv4 header with IHL < 5 (< 20 bytes) is malformed and yields no header or fingerprint.
    let short_ihl = "410000140000000040060000c0000201c0000202";
    check(&format!("bin({short_ihl}),ip.hdr"), None);
    check(&format!("bin({short_ihl}),ip.fp"), None);
    // IPv6 packet with payload length 65520 (0xfff0): 40 + 65520 must not wrap u16.
    let v6_huge_payload = format!("60200000fff0068020010db800000000000000000000000120010db8000000000000000000000002{TCP_SEGMENT}");
    let ctx = TestCtx::get("/");
    let fp = set()
        .expr(&format!("bin({v6_huge_payload}),ip.fp"))
        .unwrap()
        .eval(&ctx, &mut Scratch::default());
    assert!(fp.is_some());
}

#[test]
fn tcp_segment_fields() {
    check(&format!("bin({TCP_SEGMENT}),tcp.src"), int(40_000));
    check(&format!("bin({TCP_SEGMENT}),tcp.dst"), int(80));
    check(&format!("bin({TCP_SEGMENT}),tcp.seq"), int(16_909_060));
    check(&format!("bin({TCP_SEGMENT}),tcp.flags"), int(0xc2));
    check(&format!("bin({TCP_SEGMENT}),tcp.win"), int(64_240));
    check(&format!("bin({TCP_SEGMENT}),tcp.options.mss"), int(1460));
    check(&format!("bin({TCP_SEGMENT}),tcp.options.sack"), int(1));
    check(&format!("bin({TCP_SEGMENT}),tcp.options.tsopt"), int(1));
    check(&format!("bin({TCP_SEGMENT}),tcp.options.tsval"), int(168_496_141));
    check(&format!("bin({TCP_SEGMENT}),tcp.options.wscale"), int(7));
    check(&format!("bin({TCP_SEGMENT}),tcp.options.wsopt"), int(1));
    check(&format!("bin({TCP_SEGMENT}),tcp.options_list"), bin(&[2, 1, 3, 4, 8]));
    // Without options: the option fields are 0 and the list is empty.
    let plain = "9c40005000000001000000005010100000000000";
    check(&format!("bin({plain}),tcp.options.mss"), int(0));
    check(&format!("bin({plain}),tcp.options.sack"), int(0));
    check(&format!("bin({plain}),tcp.options.tsval"), int(0));
    check(&format!("bin({plain}),tcp.options_list"), bin(&[]));
    check("bin(9c40),tcp.src", None);
    check("bin(9c40005000000001000000005010100000000000),tcp.options.mss", int(0));
}

#[test]
fn ethernet_frame_fields() {
    check(&format!("bin({ETH_IP4}),eth.dst"), bin(&unhex("001122334455")));
    check(&format!("bin({ETH_IP4}),eth.src"), bin(&unhex("66778899aabb")));
    check(&format!("bin({ETH_IP4}),eth.proto"), int(0x0800));
    check(&format!("bin({ETH_IP4}),eth.vlan"), None);
    check(&format!("bin({ETH_IP4}),eth.hdr"), bin(&unhex("00112233445566778899aabb0800")));
    check(&format!("bin({ETH_IP4}),eth.data"), bin(&unhex(IP4_PACKET)));
    // One 802.1Q tag: the VLAN ID, and the EtherType after the tag.
    check(&format!("bin({ETH_VLAN}),eth.vlan"), int(100));
    check(&format!("bin({ETH_VLAN}),eth.proto"), int(0x0800));
    check(&format!("bin({ETH_VLAN}),eth.hdr"), bin(&unhex("00112233445566778899aabb810000640800")));
    check(&format!("bin({ETH_VLAN}),eth.data"), bin(&unhex(IP4_PACKET)));
    // Two tags: the innermost VLAN ID counts.
    check(&format!("bin({ETH_QINQ}),eth.vlan"), int(100));
    check(&format!("bin({ETH_QINQ}),eth.proto"), int(0x86dd));
    check(&format!("bin({ETH_IP6}),eth.proto"), int(0x86dd));
    check(&format!("bin({ETH_IP6}),eth.data"), bin(&unhex(IP6_PACKET)));
    // A frame cut short.
    check("bin(00112233),eth.dst", None);
    check("bin(00112233445566778899aa),eth.src", None);
}

// --- base64url and time (batch 2) ---------------------------------------------------------------

#[test]
fn ub64enc_is_unpadded_base64url() {
    // RFC 4648 section 10 vectors, without the padding; src/base64.c writes no '='.
    check("str(),ub64enc", st(""));
    check("str(f),ub64enc", st("Zg"));
    check("str(fo),ub64enc", st("Zm8"));
    check("str(foo),ub64enc", st("Zm9v"));
    check("str(foob),ub64enc", st("Zm9vYg"));
    check("str(fooba),ub64enc", st("Zm9vYmE"));
    check("str(foobar),ub64enc", st("Zm9vYmFy"));
    // 0xfb 0xff is "+/8=" in base64 and "-_8" in base64url.
    check("bin(fbff),ub64enc", st("-_8"));
    check("bin(fbff),base64", st("+/8="));
    check("str(-_8),ub64dec", bin(&[0xfb, 0xff]));
    check("str(Zm9vYmFy),ub64dec", bin(b"foobar"));
    // Probed against base64urldec (src/base64.c): '=' decodes as 63 and is not padding, and a length of
    // 1 mod 4 fails.
    check("str(Zg),ub64dec", bin(b"f"));
    check("str(Zg==),ub64dec", bin(&[0x66, 0x0f, 0xff]));
    check("str(-_8=),ub64dec", bin(&[0xfb, 0xff, 0x3f]));
    check("str(Z),ub64dec", None);
    // base64dec: padding only at the end of a quantum, and each quantum is checked on its own.
    check("str(Zg==),b64dec", bin(b"f"));
    check("str(Zm8=Zm8=),b64dec", bin(b"fofo"));
    check("str(Zg),b64dec", None);
    check("str(+/8=),b64dec", bin(&[0xfb, 0xff]));
    check("str(),b64dec", bin(&[]));
    check("str(Z=g),b64dec", None);
}

/// The C library's `strftime` on `localtime_r` (or `gmtime_r`) of `secs`: the reference the
/// converters must match (src/sample.c, conv_time_common).
fn c_strftime(secs: i64, fmt: &str, local: bool) -> String {
    use std::ffi::{CStr, CString};
    let t = secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `t` and `tm` are valid for the duration of the calls; the output buffer is sized.
    unsafe {
        if local {
            libc::localtime_r(&t, &mut tm);
        } else {
            libc::gmtime_r(&t, &mut tm);
        }
        let c_fmt = CString::new(fmt).expect("format");
        let mut buf = [0 as libc::c_char; 256];
        let n = libc::strftime(buf.as_mut_ptr(), buf.len(), c_fmt.as_ptr(), &tm);
        CStr::from_ptr(buf.as_ptr()).to_str().expect("utf8")[..n].to_owned()
    }
}

#[test]
fn ltime_and_utime_match_the_c_library() {
    let fmt = "%Y-%m-%d %H:%M:%S";
    for secs in [0i64, 1_700_000_000, 1_234_567_890, 951_782_400] {
        check(&format!("int({secs}),utime('{fmt}')"), st(&c_strftime(secs, fmt, false)));
        check(&format!("int({secs}),ltime('{fmt}')"), st(&c_strftime(secs, fmt, true)));
        // The offset is in the unit of the input and is added before the conversion.
        check(&format!("int({secs}),ltime('{fmt}',3600)"), st(&c_strftime(secs + 3600, fmt, true)));
    }
    check("int(1700000000),utime('%a %b %e %j %%')", st(&c_strftime(1_700_000_000, "%a %b %e %j %%", false)));
    assert!(set().expr("int(1),utime(%Q)").is_err(), "an invalid strftime conversion is rejected");
}

#[test]
fn ms_and_us_ltime_match_the_c_library() {
    let fmt = "%Y-%m-%d %H:%M:%S";
    check(
        &format!("int(1700000000123),ms_ltime('{fmt}')"),
        st(&c_strftime(1_700_000_000, fmt, true)),
    );
    check(
        &format!("int(1700000000999),ms_utime('{fmt}')"),
        st(&c_strftime(1_700_000_000, fmt, false)),
    );
    check(
        &format!("int(1700000000123456),us_ltime('{fmt}')"),
        st(&c_strftime(1_700_000_000, fmt, true)),
    );
    check(
        &format!("int(1700000000123456),us_utime('{fmt}')"),
        st(&c_strftime(1_700_000_000, fmt, false)),
    );
    // Negative inputs round toward the earlier second.
    check(&format!("int(-1),ms_utime('{fmt}')"), st(&c_strftime(-1, fmt, false)));
}

#[test]
fn nbsrv_reads_the_backend_counter() {
    let ctx = TestCtx {
        counters: vec![("nbsrv".to_owned(), Some("be1".to_owned()), 3)],
        ..TestCtx::default()
    };
    assert_eq!(run_ctx("str(be1),nbsrv", &ctx), int(3));
    // An unknown backend has no counter, so there is no value.
    assert_eq!(run_ctx("str(be2),nbsrv", &ctx), None);
}

// --- Robustness -----------------------------------------------------------------------------------

/// Every converter, prepared with a few argument shapes, runs on arbitrary input of every sample
/// type without panicking. Prepare errors are fine (they are configuration errors); a panic is not.
mod no_panic {
    use proptest::prelude::*;
    use std::borrow::Cow;
    use uniproxy_acl::conv::{MAP_TABLE, PrepEnv, Scratch, TABLE, prepare};
    use uniproxy_acl::ctx::TestCtx;
    use uniproxy_acl::fetch::ArgSpec;
    use uniproxy_acl::sample::{Arg, Sample};

    /// Argument shapes for a signature: integers, plain strings, and variable names.
    fn args_for(sig: &str, shape: u8) -> Vec<Arg> {
        sig.bytes()
            .map(|letter| match (letter, shape % 3) {
                (b'i', 0) => Arg::Int(3),
                (b'i', _) => Arg::Str("txn.n".into()),
                (_, 0) => Arg::Str("ab".into()),
                (_, 1) => Arg::Str("txn.x".into()),
                (_, _) => Arg::Int(-1),
            })
            .collect()
    }

    fn samples(bytes: &[u8], n: i64) -> Vec<Sample<'static>> {
        vec![
            Sample::Bin(Cow::Owned(bytes.to_vec())),
            Sample::Str(Cow::Owned(bytes.to_vec())),
            Sample::Int(n),
            Sample::Bool(n % 2 == 0),
            Sample::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::from(n as u32))),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn no_converter_panics_on_arbitrary_input(
            bytes in proptest::collection::vec(any::<u8>(), 0..96),
            n in any::<i64>(),
        ) {
            let ctx = TestCtx::default();
            for def in TABLE.iter().chain(MAP_TABLE.iter()) {
                // Arity: the smallest and the largest argument count the signature allows.
                let counts: Vec<usize> = match def.args {
                    ArgSpec::None => vec![0],
                    ArgSpec::Some { min, max } => vec![usize::from(min), usize::from(max)],
                };
                for count in counts {
                    for shape in 0..3u8 {
                        let args: Vec<Arg> = args_for(def.sig, shape).into_iter().take(count).collect();
                        if args.len() != count {
                            continue;
                        }
                        let Ok(prep) = prepare(def, &args, &PrepEnv::default()) else { continue };
                        for sample in samples(&bytes, n) {
                            let mut scratch = Scratch::default();
                            let _ = (def.f)(sample, &prep, &ctx, &mut scratch);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn hdng_rej_name_picks_the_lowest_reject_flag() {
    check("int(1024),hdng_rej_name", st("reject-ctl-in-header-trailer"));
    check("int(1025),hdng_rej_name", st("reject-duplicate-host-header"));
    check("int(32768),hdng_rej_name", st("reject-out-of-range-status"));
    // Delete flags and "all" alone are not reject rules.
    check("int(256),hdng_rej_name", None);
    check("int(0),hdng_rej_name", None);
}

// --- FIX (batch 2) ------------------------------------------------------------------------------

/// FIX messages with their BodyLength and CheckSum computed by hand as the FIX rules define them:
/// the length counts the bytes after the BodyLength field up to the CheckSum tag, and the checksum
/// is the byte sum before the CheckSum tag, modulo 256.
#[test]
fn fix_is_valid_checks_length_checksum_and_order() {
    let valid = "383d4649582e342e3201393d33300133353d300134393d53454e4445520135363d5441524745540133343d310131303d31323901";
    check(&format!("bin({valid}),fix_is_valid"), Some(Sample::Bool(true)));
    // A wrong checksum, a wrong body length, a wrong version, and BeginString not first.
    let bad_checksum = "383d4649582e342e3201393d33300133353d300134393d53454e4445520135363d5441524745540133343d310131303d30303101";
    let bad_length = "383d4649582e342e3201393d330133353d300134393d53454e4445520135363d5441524745540133343d310131303d30383101";
    let wrong_version = "383d4649582e392e3901393d33300133353d300134393d53454e4445520135363d5441524745540133343d310131303d31343101";
    // BeginString must come first: this one starts with BodyLength.
    let not_first = "393d33300133353d300134393d53454e4445520135363d5441524745540133343d3101383d4649582e342e320131303d30303001";
    for bad in [bad_checksum, bad_length, wrong_version, not_first] {
        check(&format!("bin({bad}),fix_is_valid"), Some(Sample::Bool(false)));
    }
    // A user-defined tag (10000 to 19999) is accepted anywhere; its length and checksum are right.
    let user_tag = "383d4649582e342e3201393d33380133353d300134393d53454e4445520135363d5441524745540133343d310131303030313d780131303d30343901";
    check(&format!("bin({user_tag}),fix_is_valid"), Some(Sample::Bool(true)));
    // Cut short before the CheckSum, or shorter than the minimum: more data is needed.
    let truncated = "383d4649582e342e3201393d33300133353d300134393d53454e4445520135363d5441524745540133343d3101";
    check(&format!("bin({truncated}),fix_is_valid"), None);
    check("bin(383d4649582e342e3201393d350133353d3001),fix_is_valid", None);
}

#[test]
fn fix_tag_value_by_number_and_name() {
    let valid = "383d4649582e342e3201393d33300133353d300134393d53454e4445520135363d5441524745540133343d310131303d31323901";
    check(&format!("bin({valid}),fix_tag_value(35)"), bin(b"0"));
    check(&format!("bin({valid}),fix_tag_value(MsgType)"), bin(b"0"));
    check(&format!("bin({valid}),fix_tag_value(SenderCompID)"), bin(b"SENDER"));
    check(&format!("bin({valid}),fix_tag_value(8)"), bin(b"FIX.4.2"));
    check(&format!("bin({valid}),fix_tag_value(BodyLength)"), bin(b"30"));
    // Not present: no value.
    check(&format!("bin({valid}),fix_tag_value(52)"), None);
    // CheckSum is returned like any other tag; only tags after it are not searched.
    check(&format!("bin({valid}),fix_tag_value(10)"), bin(b"129"));
    assert!(set().expr("str(a),fix_tag_value(Nope)").unwrap_err().message.contains("Unknown FIX tag"));
}


// --- curve2name ----------------------------------------------------------------------------------

#[test]
fn curve2name_gives_the_name_in_the_asked_convention() {
    // RFC 8422 and RFC 7919: P-256 is group 23, x25519 is 29, ffdhe2048 is 256.
    check("int(23),curve2name(iana)", st("secp256r1"));
    check("int(23),curve2name(ansi)", st("prime256v1"));
    check("int(23),curve2name(nist)", st("P-256"));
    check("int(29),curve2name(iana)", st("x25519"));
    check("int(256),curve2name(iana)", st("ffdhe2048"));
    // A name is matched without regard to case, and an alias gives the canonical name.
    check("str(SECP256R1),curve2name(ansi)", st("prime256v1"));
    check("str(ecdh_x25519),curve2name(iana)", st("x25519"));
    check("str(P-384),curve2name(iana)", st("secp384r1"));
    // A group with no name in the asked convention gives its number.
    check("int(24),curve2name(ansi)", st("24"));
    // Unknown input is returned as it is.
    check("int(999),curve2name(iana)", st("999"));
    check("str(nosuchgroup),curve2name(iana)", st("nosuchgroup"));
    // The format is fixed when the configuration is read.
    assert!(set().expr("int(23),curve2name(der)").is_err());
}

// --- x509_v_err_str ------------------------------------------------------------------------------

#[test]
fn x509_v_err_str_names_the_openssl_code() {
    // The codes of OpenSSL's x509_vfy.h (X509_V_ERR_*); the output is the macro name.
    check("int(0),x509_v_err_str", st("X509_V_OK"));
    check("int(2),x509_v_err_str", st("X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT"));
    check("int(9),x509_v_err_str", st("X509_V_ERR_CERT_NOT_YET_VALID"));
    check("int(10),x509_v_err_str", st("X509_V_ERR_CERT_HAS_EXPIRED"));
    check("int(18),x509_v_err_str", st("X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT"));
    check("int(19),x509_v_err_str", st("X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN"));
    check("int(20),x509_v_err_str", st("X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY"));
    check("int(28),x509_v_err_str", st("X509_V_ERR_CERT_REJECTED"));
    // A number OpenSSL does not define is printed as a number.
    check("int(-7),x509_v_err_str", st("-7"));
    check("int(9999),x509_v_err_str", st("9999"));
}

#[test]
fn ocsp_check_err_str_gives_the_message_of_the_do_ocsp_request_code() {
    // The codes of do-ocsp-request's reason-var (configuration.txt, do-ocsp-request); 0 and any
    // other number give the empty string.
    check("int(0),ocsp_check_err_str", st(""));
    check("int(2),ocsp_check_err_str", st("OCSP unknown cert"));
    check("int(6),ocsp_check_err_str", st("OCSP response has expired"));
    check("int(9),ocsp_check_err_str", st("CID mismatch"));
    check("int(11),ocsp_check_err_str", st("Timeout"));
    check("int(12),ocsp_check_err_str", st(""));
    check("int(-1),ocsp_check_err_str", st(""));
}

// --- srv_is_up, srv_queue, fe_exists (the names of the input) --------------------------------

/// The counters of the proxy at the time of the request, as `Ctx::counter` gives them.
fn runtime_ctx() -> TestCtx {
    let mut ctx = TestCtx::default();
    ctx.counters.push(("srv_is_up".to_owned(), Some("web/one".to_owned()), 1));
    ctx.counters.push(("srv_is_up".to_owned(), Some("web/two".to_owned()), 0));
    ctx.counters.push(("srv_queue".to_owned(), Some("web/one".to_owned()), 4));
    ctx.counters.push(("fe_exists".to_owned(), Some("public".to_owned()), 1));
    ctx
}

#[test]
fn srv_is_up_and_srv_queue_take_the_server_from_the_input() {
    let ctx = runtime_ctx();
    assert_eq!(run_ctx("str(web/one),srv_is_up", &ctx), Some(Sample::Bool(true)));
    assert_eq!(run_ctx("str(web/two),srv_is_up", &ctx), Some(Sample::Bool(false)));
    assert_eq!(run_ctx("str(web/one),srv_queue", &ctx), int(4));
    // Unknown servers fail, as HAProxy's sample_conv_srv gives NULL for them.
    assert_eq!(run_ctx("str(web/none),srv_is_up", &ctx), None);
    assert_eq!(run_ctx("str(web/none),srv_queue", &ctx), None);
    // The empty name is no server; a missing sample is no answer.
    assert_eq!(run_ctx("str(),srv_is_up", &ctx), None);
    assert_eq!(run_ctx("var(txn.none),srv_queue", &ctx), None);
    // A binary input that is not text is no name of the proxy.
    assert_eq!(run_ctx("bin(ff),srv_is_up", &ctx), None);
}

#[test]
fn fe_exists_is_false_for_any_other_name() {
    let ctx = runtime_ctx();
    assert_eq!(run_ctx("str(public),fe_exists", &ctx), Some(Sample::Bool(true)));
    assert_eq!(run_ctx("str(private),fe_exists", &ctx), Some(Sample::Bool(false)));
    assert_eq!(run_ctx("str(),fe_exists", &ctx), Some(Sample::Bool(false)));
    assert_eq!(run_ctx("bin(ff),fe_exists", &ctx), Some(Sample::Bool(false)));
    // A number is its text: there is no frontend named 1.
    assert_eq!(run_ctx("int(1),fe_exists", &ctx), Some(Sample::Bool(false)));
    assert_eq!(run_ctx("var(txn.none),fe_exists", &ctx), None, "a missing sample is no answer");
}

#[test]
fn runtime_converters_take_no_arguments() {
    assert!(set().expr("str(a),srv_is_up(x)").is_err());
    assert!(set().expr("str(a),fe_exists(x)").is_err());
}

// --- set-var and unset-var as converters ------------------------------------------------------

/// Evaluates `expr` and returns what it sets: the sample, and the writes of the converters.
fn writes(expr: &str, ctx: &TestCtx) -> (Option<Sample<'static>>, Vec<(String, Option<Sample<'static>>)>) {
    let e = set().rule_expr(expr).unwrap_or_else(|err| panic!("compile {expr}: {err}"));
    let got = e.eval(ctx, &mut Scratch::default()).map(|v| v.into_owned());
    (got, ctx.var_writes.take())
}

#[test]
fn set_var_stores_the_sample_and_passes_it_on() {
    let ctx = TestCtx::default();
    let (got, w) = writes("str(hello),set-var(txn.greeting)", &ctx);
    assert_eq!(got, st("hello"), "the sample goes on");
    assert_eq!(w, vec![("txn.greeting".to_owned(), st("hello"))]);
    let (got, w) = writes("int(7),set-var(sess.n)", &ctx);
    assert_eq!((got, w), (int(7), vec![("sess.n".to_owned(), int(7))]), "a number keeps its type");
}

#[test]
fn set_var_conditions_decide_whether_it_is_stored() {
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.old".to_owned(), Sample::Str(Cow::Owned(b"x".to_vec()))));
    ctx.vars.push(("txn.num".to_owned(), Sample::Int(5)));
    // ifexists and ifnotexists look at the variable the converter writes.
    assert!(writes("str(a),set-var(txn.old,ifexists)", &ctx).1.len() == 1);
    assert!(writes("str(a),set-var(txn.old,ifnotexists)", &ctx).1.is_empty());
    assert!(writes("str(a),set-var(txn.new,ifnotexists)", &ctx).1.len() == 1);
    assert!(writes("str(a),set-var(txn.new,ifexists)", &ctx).1.is_empty());
    // ifset and ifnotset: the variable has a value now.
    assert!(writes("str(a),set-var(txn.old,ifset)", &ctx).1.len() == 1);
    assert!(writes("str(a),set-var(txn.new,ifnotset)", &ctx).1.len() == 1);
    // ifempty: the new value is empty; ifnotempty: it is not.
    assert!(writes("str(),set-var(txn.new,ifempty)", &ctx).1.len() == 1);
    assert!(writes("str(a),set-var(txn.new,ifempty)", &ctx).1.is_empty());
    assert!(writes("str(a),set-var(txn.new,ifnotempty)", &ctx).1.len() == 1);
    // ifgt stores when the current value is greater than the new one, iflt when it is less
    // (vars.c): the current value is 5.
    assert!(writes("int(3),set-var(txn.num,ifgt)", &ctx).1.len() == 1, "5 > 3");
    assert!(writes("int(9),set-var(txn.num,ifgt)", &ctx).1.is_empty(), "not 5 > 9");
    assert!(writes("int(9),set-var(txn.num,iflt)", &ctx).1.len() == 1, "5 < 9");
    assert!(writes("int(3),set-var(txn.num,iflt)", &ctx).1.is_empty(), "not 5 < 3");
    // All conditions must hold.
    assert!(writes("int(3),set-var(txn.num,ifgt,iflt)", &ctx).1.is_empty());
    // A process variable exists from the start.
    assert!(writes("str(a),set-var(proc.any,ifexists)", &ctx).1.len() == 1);
}

#[test]
fn unset_var_removes_and_passes_the_sample_on() {
    let ctx = TestCtx::default();
    let (got, w) = writes("str(keep),unset-var(txn.gone)", &ctx);
    assert_eq!((got, w), (st("keep"), vec![("txn.gone".to_owned(), None)]));
}

#[test]
fn var_converters_refuse_bad_arguments_at_load() {
    let s = set();
    assert!(s.rule_expr("str(a),set-var").is_err(), "a name is needed");
    assert!(s.rule_expr("str(a),set-var()").is_err(), "an empty name");
    assert!(s.rule_expr("str(a),set-var(foo)").is_err(), "not a scope.name");
    assert!(s.rule_expr("str(a),set-var(txn.x,ifwhat)").unwrap_err().message.contains("unknown set-var condition"));
    assert!(s.rule_expr("str(a),unset-var").is_err());
    assert!(s.rule_expr("str(a),unset-var(txn.x,ifexists)").is_err(), "unset-var takes no condition");
}

// --- capture-req and capture-res as converters ---------------------------------------------

#[test]
fn capture_converters_store_the_sample_in_their_slot() {
    let ctx = TestCtx::default();
    let mut scratch = Scratch::default();
    let got = set().rule_expr("str(hello),capture-req(2)").unwrap().eval(&ctx, &mut scratch).map(|v| v.into_owned());
    assert_eq!(got, st("hello"), "the sample goes on");
    assert_eq!(ctx.capture_writes.take(), vec![(false, 2, b"hello".to_vec())]);
    set().rule_expr("int(42),capture-res(0)").unwrap().eval(&ctx, &mut scratch);
    assert_eq!(ctx.capture_writes.take(), vec![(true, 0, b"42".to_vec())], "a number is stored as its text");
}

#[test]
fn capture_converters_refuse_bad_slots_at_load() {
    let s = set();
    assert!(s.rule_expr("str(a),capture-req").is_err(), "a slot is needed");
    assert!(s.rule_expr("str(a),capture-req(-1)").is_err(), "not a slot");
    assert!(s.rule_expr("str(a),capture-res(x)").is_err(), "a slot is a number");
    assert!(s.rule_expr("str(a),capture-res(0,1)").is_err());
}

// --- when ------------------------------------------------------------------------------------------

#[test]
fn when_gives_the_input_only_when_the_condition_holds() {
    use uniproxy_acl::fact::Fact;
    let mut ctx = TestCtx::default();
    ctx.facts.push((Fact::Anomaly, Sample::Bool(true)));
    assert_eq!(run_ctx("str(a),when(error)", &ctx), st("a"));
    assert_eq!(run_ctx("str(a),when(!error)", &ctx), None);
    assert_eq!(run_ctx("str(a),when(normal)", &ctx), None);
    ctx.facts = vec![(Fact::Anomaly, Sample::Bool(false))];
    assert_eq!(run_ctx("str(a),when(normal)", &ctx), st("a"));
    // Before the answer is known neither way gives the sample: the converter has nothing to say.
    let none = TestCtx::default();
    assert_eq!(run_ctx("str(a),when(error)", &none), None);
    assert_eq!(run_ctx("str(a),when(normal)", &none), None);
    assert_eq!(run_ctx("str(a),when(forwarded)", &none), None);
    assert_eq!(run_ctx("str(a),when(stopping)", &none), None, "the process is not stopping in a test");
    assert_eq!(run_ctx("str(a),when(toapplet)", &none), None);
    assert_eq!(run_ctx("str(a),when(!toapplet)", &none), st("a"));
}

#[test]
fn when_acl_evaluates_the_named_acl_inline() {
    let mut s = set();
    s.add_line("acl hit var(txn.h) -m str yes").unwrap();
    let mut ctx = TestCtx::default();
    ctx.vars.push(("txn.h".to_owned(), Sample::Str(Cow::Owned(b"yes".to_vec()))));
    let mut scratch = Scratch::default();
    let got = s.expr("str(a),when(acl,hit)").unwrap().eval(&ctx, &mut scratch).map(|v| v.into_owned());
    assert_eq!(got, st("a"));
    let got = s.expr("str(a),when(!acl,hit)").unwrap().eval(&ctx, &mut scratch).map(|v| v.into_owned());
    assert_eq!(got, None);
    let s = set();
    assert!(s.expr("str(a),when(acl,nope)").unwrap_err().message.contains("there is no acl 'nope'"));
    assert!(s.expr("str(a),when(frob)").unwrap_err().message.contains("unknown condition 'frob'"));
    assert!(s.expr("str(a),when(error,x)").is_err(), "error takes no argument");
    assert!(s.expr("str(a),when(acl)").is_err(), "acl needs a name");
    assert!(s.expr("str(a),when").is_err());
}

// --- debug -----------------------------------------------------------------------------------------

#[test]
fn debug_writes_the_sample_and_passes_it_on() {
    let ctx = TestCtx::default();
    let mut scratch = Scratch::default();
    let got = set().rule_expr("str(hello),debug(track)").unwrap().eval(&ctx, &mut scratch).map(|v| v.into_owned());
    assert_eq!(got, st("hello"), "the sample goes on unchanged");
    assert_eq!(*ctx.events.borrow(), vec!["track: hello".to_owned()]);
    set().rule_expr("str(x),debug").unwrap().eval(&ctx, &mut scratch);
    assert_eq!(ctx.events.borrow()[1], ": x", "no prefix: nothing before the colon");
    set().rule_expr("str(y),debug(,stderr)").unwrap().eval(&ctx, &mut scratch);
    assert_eq!(ctx.events.borrow()[2], ": y");
}

#[test]
fn debug_cuts_a_long_sample_and_refuses_unknown_destinations() {
    let ctx = TestCtx::default();
    let mut scratch = Scratch::default();
    let long = "z".repeat(1000);
    let e = set().rule_expr(&format!("str({long}),debug(p)")).unwrap();
    let got = e.eval(&ctx, &mut scratch).map(|v| v.into_owned());
    assert_eq!(got, st(&long), "the sample itself is not cut");
    assert_eq!(ctx.events.borrow()[0].len(), "p: ".len() + uniproxy_acl::conv::DEBUG_MAX);
    let s = set();
    assert!(s.rule_expr("str(a),debug(p,elsewhere)").unwrap_err().message.contains("unknown destination 'elsewhere'"));
    assert!(s.rule_expr("str(a),debug(p,buf0,x)").is_err(), "at most two arguments");
}

/// What stores a variable, a capture or a line has nowhere to do it outside of a rule.
#[test]
fn a_converter_with_an_effect_is_refused_outside_of_rules() {
    let mut s = set();
    s.add_line("acl marks src,set-var(txn.seen) -m found").unwrap();
    for (expr, named) in [
        ("src,set-var(txn.a)", "set-var"),
        ("src,unset-var(txn.a)", "unset-var"),
        ("src,capture-req(0)", "capture-req"),
        ("src,capture-res(0)", "capture-res"),
        ("src,debug", "debug"),
        ("src,when(acl,marks)", "set-var"),
    ] {
        assert!(s.rule_expr(expr).is_ok(), "{expr}");
        let e = s.expr(expr).unwrap_err().message;
        assert!(e.contains(named) && e.contains("only a rule"), "{expr}: {e}");
    }
    assert!(s.rule_condition("if marks").is_ok());
    assert!(s.condition("if marks").is_err());
}
