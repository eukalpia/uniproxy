//! ACL declarations, condition parsing and evaluation (configuration.txt 7.1, 7.2, 7.4) and
//! sample expressions (7.3).

use std::borrow::Cow;
use std::net::IpAddr;
use std::path::PathBuf;

use uniproxy_acl::cond::{AclSet, ParseError, Registry, split_words};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::{Ctx, TestCtx};
use uniproxy_acl::fetch::{ArgSpec, FetchDef};
use uniproxy_acl::sample::{Arg, Kind, Sample};

// --- Stand-in fetches (the real table is owned by the fetch module) ----------------------------

fn f_url<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Str(Cow::Borrowed(ctx.url()?)))
}

fn f_path<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    let u = ctx.url()?;
    let end = u.iter().position(|&c| c == b'?').unwrap_or(u.len());
    Some(Sample::Str(Cow::Borrowed(&u[..end])))
}

fn f_method<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Str(Cow::Borrowed(ctx.method()?)))
}

fn f_ver<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Str(Cow::Borrowed(ctx.http_version()?)))
}

fn f_src<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    ctx.src().map(|a| Sample::Ip(a.ip()))
}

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

fn f_req_len<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    Some(Sample::Int(i64::try_from(ctx.req_body()?.len()).ok()?))
}

/// `str(text)`: a literal string.
fn f_str<'c>(_: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    match args.first()? {
        Arg::Str(s) => Some(Sample::Str(Cow::Owned(s.clone().into_bytes()))),
        Arg::Int(v) => Some(Sample::Str(Cow::Owned(v.to_string().into_bytes()))),
        Arg::Net(..) => None,
    }
}

/// `bin(hex)`: a binary sample decoded from hex digits.
fn f_bin<'c>(_: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let Arg::Str(h) = args.first()? else { return None };
    let bytes: Option<Vec<u8>> = h
        .as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect();
    Some(Sample::Bin(Cow::Owned(bytes?)))
}

static URL: FetchDef = FetchDef { name: "url", args: ArgSpec::None, out: Kind::Str, f: f_url, each: None };
static PATH: FetchDef = FetchDef { name: "path", args: ArgSpec::None, out: Kind::Str, f: f_path, each: None };
static METHOD: FetchDef = FetchDef { name: "method", args: ArgSpec::None, out: Kind::Str, f: f_method, each: None };
static VER: FetchDef = FetchDef { name: "req.ver", args: ArgSpec::None, out: Kind::Str, f: f_ver, each: None };
static SRC: FetchDef = FetchDef { name: "src", args: ArgSpec::None, out: Kind::Ip, f: f_src, each: None };
static HDR: FetchDef = FetchDef { name: "hdr", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Str, f: f_hdr, each: None };
static HDR_VAL: FetchDef = FetchDef {
    name: "req.hdr_val",
    args: ArgSpec::Some { min: 1, max: 1 },
    out: Kind::Str,
    f: f_hdr,
    each: None,
};
static REQ_LEN: FetchDef = FetchDef { name: "req.len", args: ArgSpec::None, out: Kind::Int, f: f_req_len, each: None };
static STR: FetchDef = FetchDef { name: "str", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Str, f: f_str, each: None };
static BIN: FetchDef = FetchDef { name: "bin", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Bin, f: f_bin, each: None };

fn registry() -> Registry {
    Registry::new()
        .with_fetch(&URL)
        .with_fetch(&PATH)
        .with_fetch(&METHOD)
        .with_fetch(&VER)
        .with_fetch(&SRC)
        .with_fetch(&HDR)
        .with_fetch(&HDR_VAL)
        .with_fetch(&REQ_LEN)
        .with_fetch(&STR)
        .with_fetch(&BIN)
}

fn set() -> AclSet {
    AclSet::with_registry(registry()).with_base_dir(temp_dir())
}

fn temp_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cond-tests");
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn eval(set: &AclSet, cond: &str, ctx: &TestCtx) -> bool {
    let c = set.condition(cond).unwrap_or_else(|e| panic!("{cond}: {e}"));
    c.eval(ctx, &mut Scratch::default())
}

fn err_of(set: &AclSet, cond: &str) -> ParseError {
    match set.condition(cond) {
        Err(e) => e,
        Ok(_) => panic!("expected an error for {cond:?}"),
    }
}

fn ctx(url: &str, method: &str) -> TestCtx {
    let mut c = TestCtx::get(url);
    c.method = Some(method.as_bytes().to_vec());
    c
}

// --- Word splitting (section 2.2) ---------------------------------------------------------------

fn texts(line: &str) -> Vec<String> {
    split_words(line).expect("split").into_iter().map(|w| w.text).collect()
}

#[test]
fn words_quotes_and_escapes() {
    assert_eq!(texts("a b  c"), ["a", "b", "c"]);
    assert_eq!(texts(r#"acl x path_beg '/a b' "c d""#), ["acl", "x", "path_beg", "/a b", "c d"]);
    assert_eq!(texts(r#""say \"hi\"""#), [r#"say "hi""#]);
    assert_eq!(texts(r"'no \escape'"), [r"no \escape"]);
    assert_eq!(texts(r"a\ b"), ["a b"]);
    assert_eq!(texts(r"\#notcomment"), ["#notcomment"]);
    assert_eq!(texts(r"\x41\x0a"), ["A\n"]);
    assert_eq!(texts(r"\n\t\r"), ["\n\t\r"]);
    // An unknown escape keeps its backslash, so regexes like \. survive.
    assert_eq!(texts(r"\.png$"), [r"\.png$"]);
    assert_eq!(texts(r"a\\b"), [r"a\b"]);
    assert_eq!(texts(""), Vec::<String>::new());
    assert_eq!(texts("   "), Vec::<String>::new());
}

#[test]
fn comments_and_quote_errors_have_positions() {
    assert_eq!(texts("a b # the rest is ignored"), ["a", "b"]);
    assert_eq!(texts("a#b"), ["a"]);
    let e = split_words("x 'abc").unwrap_err();
    assert_eq!(e.pos, 2, "position of the opening quote");
    let e = split_words(r#"x "abc"#).unwrap_err();
    assert_eq!(e.pos, 2);
    let e = split_words(r"x \xZZ").unwrap_err();
    assert_eq!(e.pos, 2);
}

// --- Conditions: precedence, negation, anonymous ACLs ---------------------------------------------

fn three_acls(set: &mut AclSet) {
    set.add_line("acl a path -m beg /a").unwrap();
    set.add_line("acl b path -m end .txt").unwrap();
    set.add_line("acl c method -m str GET").unwrap();
}

#[test]
fn implicit_and_binds_tighter_than_or() {
    let mut s = set();
    three_acls(&mut s);
    // "a b || c" is "(a AND b) OR c".
    let cases = [
        ("/q/x.txt", "GET", true, "a=F b=T c=T: OR branch"),
        ("/a/x.txt", "POST", true, "a=T b=T: AND branch"),
        ("/a/x.bin", "POST", false, "a=T b=F c=F"),
        ("/a/x.bin", "GET", true, "a=T b=F c=T"),
        ("/q/x.bin", "POST", false, "all false"),
    ];
    for (url, method, expected, why) in cases {
        assert_eq!(eval(&s, "a b || c", &ctx(url, method)), expected, "{why}");
        assert_eq!(eval(&s, "a b or c", &ctx(url, method)), expected, "{why} (or)");
    }
}

#[test]
fn negation_forms() {
    let mut s = set();
    three_acls(&mut s);
    let c = ctx("/a/x.txt", "GET");
    assert!(!eval(&s, "!a", &c));
    assert!(!eval(&s, "! a", &c));
    assert!(eval(&s, "!a !b || c", &ctx("/q/x.txt", "GET")), "(!a AND !b) OR c");
    assert!(eval(&s, "!a", &ctx("/q/x", "GET")));
}

#[test]
fn unless_inverts_the_whole_condition() {
    let mut s = set();
    three_acls(&mut s);
    assert!(eval(&s, "unless a", &ctx("/q", "GET")));
    assert!(!eval(&s, "unless a", &ctx("/a", "GET")));
    assert!(eval(&s, "if a", &ctx("/a", "GET")));
}

#[test]
fn anonymous_acls_in_braces() {
    let mut s = set();
    three_acls(&mut s);
    assert!(eval(&s, "{ method -m str GET } || a", &ctx("/q", "GET")));
    assert!(!eval(&s, "{ method -m str GET } || a", &ctx("/q", "POST")));
    assert!(eval(&s, "!{ method -m str GET }", &ctx("/q", "POST")));
    assert!(eval(&s, "if !{ path -m beg /x }", &ctx("/q", "POST")));
    // The doc's example: "monitor fail if { nbsrv(dynamic) lt 2 } || { nbsrv(static) lt 2 }".
    assert!(eval(&s, "{ str(7) -m int lt 2 } || { str(1) -m int lt 2 }", &ctx("/", "GET")));
}

#[test]
fn several_declarations_are_ored() {
    let mut s = set();
    s.add_line("acl m path -m beg /a").unwrap();
    s.add_line("acl m path -m beg /b").unwrap();
    assert!(eval(&s, "m", &ctx("/b/1", "GET")));
    assert!(eval(&s, "m", &ctx("/a/1", "GET")));
    assert!(!eval(&s, "m", &ctx("/c/1", "GET")));
}

#[test]
fn doc_example_block_request_rules() {
    // "http-request deny if HTTP_URL_STAR !METH_OPTIONS || METH_POST missing_cl"
    let mut s = set();
    s.add_line("acl missing_cl req.len -m int eq 0").unwrap();
    let cond = "HTTP_URL_STAR !METH_OPTIONS || METH_POST missing_cl";
    let mut star = ctx("*", "GET");
    assert!(eval(&s, cond, &star), "star url with a non-OPTIONS method");
    star.method = Some(b"OPTIONS".to_vec());
    assert!(!eval(&s, cond, &star));
    let mut post = ctx("/x", "POST");
    post.body = Some(Vec::new());
    assert!(eval(&s, cond, &post), "POST with an empty body matches missing_cl");
    post.body = Some(b"x".to_vec());
    assert!(!eval(&s, cond, &post), "POST with a body does not");
}

// --- Missing samples -------------------------------------------------------------------------------

#[test]
fn missing_sample_is_false_and_negation_is_true() {
    let mut s = set();
    s.add_line("acl h hdr(x-token) -m str secret").unwrap();
    let no_header = ctx("/", "GET");
    assert!(!eval(&s, "h", &no_header), "missing sample: the term is false");
    assert!(eval(&s, "!h", &no_header), "negating a missing sample gives true");
    let with = no_header.clone().header("x-token", "secret");
    assert!(eval(&s, "h", &with));
    assert!(!eval(&s, "!h", &with));
}

// --- Predefined ACLs (7.4) -----------------------------------------------------------------------

#[test]
fn predefined_acls() {
    let s = set();
    assert!(eval(&s, "TRUE", &ctx("/", "GET")));
    assert!(!eval(&s, "FALSE", &ctx("/", "GET")));
    assert!(eval(&s, "HTTP_URL_SLASH", &ctx("/x", "GET")));
    assert!(!eval(&s, "HTTP_URL_SLASH", &ctx("x", "GET")));
    assert!(eval(&s, "HTTP_URL_STAR", &ctx("*", "GET")));
    assert!(eval(&s, "HTTP_URL_ABS", &ctx("http://a/b", "GET")));
    assert!(!eval(&s, "HTTP_URL_ABS", &ctx("/b", "GET")));
    assert!(eval(&s, "METH_GET", &ctx("/", "HEAD")));
    assert!(eval(&s, "METH_GET", &ctx("/", "GET")));
    assert!(!eval(&s, "METH_GET", &ctx("/", "POST")));
    assert!(eval(&s, "METH_POST", &ctx("/", "POST")));
    let mut version = ctx("/", "GET");
    version.version = Some(b"1.0".to_vec());
    assert!(eval(&s, "HTTP_1.0", &version));
    assert!(!eval(&s, "HTTP_1.1", &version));
    let mut local = ctx("/", "GET");
    local.src = Some("127.0.0.1:5000".parse().unwrap());
    assert!(eval(&s, "LOCALHOST", &local));
    assert!(!eval(&s, "LOCALHOST", &ctx("/", "GET")), "192.0.2.1 is not local");
    let mut with_body = ctx("/", "POST");
    with_body.body = Some(b"abc".to_vec());
    assert!(eval(&s, "REQ_CONTENT", &with_body));
}

#[test]
fn predefined_method_acls_match_only_their_method() {
    let s = set();
    let want = [
        ("METH_CONNECT", "CONNECT"),
        ("METH_DELETE", "DELETE"),
        ("METH_HEAD", "HEAD"),
        ("METH_OPTIONS", "OPTIONS"),
        ("METH_PUT", "PUT"),
        ("METH_TRACE", "TRACE"),
    ];
    for (acl, method) in want {
        assert!(eval(&s, acl, &ctx("/", method)), "{acl} matches {method}");
        assert!(!eval(&s, acl, &ctx("/", "GET")), "{acl} does not match GET");
    }
    assert!(!eval(&s, "METH_HEAD", &ctx("/", "GET")));
    assert!(!eval(&s, "METH_POST", &ctx("/", "PUT")));
}

#[test]
fn predefined_http_is_true_for_a_request_with_a_version_only() {
    let s = set();
    let mut h1 = ctx("/", "GET");
    h1.version = Some(b"1.1".to_vec());
    assert!(eval(&s, "HTTP", &h1));
    let mut tcp = ctx("/", "GET");
    tcp.version = None;
    assert!(!eval(&s, "HTTP", &tcp), "a TCP session has no request version");
    assert!(!eval(&s, "HTTP_3.0", &h1));
    let mut h3 = ctx("/", "GET");
    h3.version = Some(b"3.0".to_vec());
    assert!(eval(&s, "HTTP_3.0", &h3) && !eval(&s, "HTTP_2.0", &h3));
}

#[test]
fn predefined_http_content_needs_a_content_length_above_zero() {
    let s = set();
    assert!(eval(&s, "HTTP_CONTENT", &ctx("/", "POST").header("content-length", "12")));
    assert!(!eval(&s, "HTTP_CONTENT", &ctx("/", "POST").header("content-length", "0")));
    assert!(!eval(&s, "HTTP_CONTENT", &ctx("/", "GET")));
}

#[test]
fn predefined_rdp_cookie_matches_a_request_with_a_cookie() {
    let s = set();
    let frame = crate::tls_common::rdp_request(b"Cookie: mstshash=alice\r\n");
    let mut with = TestCtx::get("/");
    with.req_payload = Some(frame);
    assert!(eval(&s, "RDP_COOKIE", &with));
    assert!(!eval(&s, "RDP_COOKIE", &TestCtx::get("/")));
}

#[test]
fn user_acl_shadows_predefined_name() {
    let mut s = set();
    s.add_line("acl TRUE path -m beg /never").unwrap();
    assert!(!eval(&s, "TRUE", &ctx("/x", "GET")));
}

// --- Errors ------------------------------------------------------------------------------------------

#[test]
fn undefined_acl_reports_its_position() {
    let mut s = set();
    three_acls(&mut s);
    let e = err_of(&s, "a || nope");
    assert_eq!(e.pos, 5);
    assert!(e.message.contains("nope"), "{e}");
}

#[test]
fn malformed_condition_errors() {
    let mut s = set();
    three_acls(&mut s);
    assert_eq!(err_of(&s, "").message, "missing condition");
    assert!(err_of(&s, "a ||").message.contains("after"));
    assert!(err_of(&s, "|| a").message.contains("before"));
    assert!(err_of(&s, "!").message.contains("'!'"));
    assert!(err_of(&s, "{ path -m beg /x").message.contains("unterminated"));
    assert!(err_of(&s, "a }").message.contains("'}'"));
    assert!(err_of(&s, "{ }").message.contains("empty"));
    assert!(err_of(&s, "a{b").message.contains("no such ACL"));
}

#[test]
fn acl_line_errors() {
    let mut s = set();
    assert!(s.add_line("acl").is_err());
    assert!(s.add_line("acl bad!name path -m str x").is_err());
    assert!(s.add_line("acl n").is_err(), "no criterion");
    assert!(s.add_line("acl n path -m nope x").is_err(), "unknown method");
    assert!(s.add_line("acl n path -m str").is_err(), "no pattern");
    // Without -m int, "gt" is an ordinary string pattern.
    s.add_line("acl n hdr(a) gt 5").unwrap();
    assert!(s.add_line("acl n2 hdr(a) -m int gt 5").is_ok());
    assert!(s.add_line("acl n path -m reg (unclosed").is_err());
    assert!(s.add_line("acl n path -m beg x -m end y").is_err(), "two -m");
    assert!(s.add_line("acl n bogus_fetch -m str x").is_err(), "unknown fetch");
    assert!(s.add_line("acl n path(extra) -m str x").is_err(), "fetch takes no args");
    // 7.1: the str method is allowed on address samples.
    s.add_line("acl n src -m str 10.0.0.1").unwrap();
}

#[test]
fn binary_sample_needs_explicit_method() {
    let mut s = set();
    assert!(s.add_line("acl x bin(00) 0000").is_err(), "binary without -m");
    s.add_line("acl x bin(00) -m bin 0001").unwrap();
    assert!(!eval(&s, "x", &ctx("/", "GET")));
}

#[test]
fn method_compatibility_is_checked() {
    let mut s = set();
    // An IP sample under -m bin is outside the compatibility matrix.
    assert!(s.add_line("acl x src -m bin 00").is_err());
    // A string sample under -m ip is allowed (cast to an address).
    s.add_line("acl y path -m ip 10.0.0.0/8").unwrap();
}

// --- Flags and files ----------------------------------------------------------------------------------

#[test]
fn ignore_case_flag_and_double_dash() {
    let mut s = set();
    s.add_line("acl i hdr(user-agent) -i curl").unwrap();
    assert!(eval(&s, "i", &ctx("/", "GET").header("user-agent", "CURL")));
    assert!(!eval(&s, "i", &ctx("/", "GET").header("user-agent", "CURL/8")), "exact match, not prefix");
    s.add_line("acl lit hdr(x) -- -i").unwrap();
    assert!(eval(&s, "lit", &ctx("/", "GET").header("x", "-i")));
    assert!(!eval(&s, "lit", &ctx("/", "GET").header("x", "I")));
}

#[test]
fn pattern_file_with_mixed_case_flags() {
    let dir = temp_dir();
    std::fs::write(dir.join("exact-ua.lst"), "# comment\n\n   Mozilla/5.0\n Ignored leading space\n").unwrap();
    std::fs::write(dir.join("generic-ua.lst"), "curl\n").unwrap();
    let mut s = set();
    // "-i" applies to the subsequent patterns, not to the file before it (7.1).
    s.add_line("acl valid-ua hdr(user-agent) -f exact-ua.lst -i -f generic-ua.lst test")
        .unwrap();
    assert!(eval(&s, "valid-ua", &ctx("/", "GET").header("user-agent", "Mozilla/5.0")));
    assert!(!eval(&s, "valid-ua", &ctx("/", "GET").header("user-agent", "mozilla/5.0")), "exact file is case-sensitive");
    assert!(eval(&s, "valid-ua", &ctx("/", "GET").header("user-agent", "CURL")), "generic file is insensitive");
    assert!(eval(&s, "valid-ua", &ctx("/", "GET").header("user-agent", "TEST")), "word after -i is insensitive");
    // A leading space in the file keeps a pattern that begins with '#'.
    std::fs::write(dir.join("hash.lst"), " #tag\n").unwrap();
    s.add_line("acl hashy hdr(x) -f hash.lst").unwrap();
    assert!(eval(&s, "hashy", &ctx("/", "GET").header("x", "#tag")));
}

#[test]
fn pattern_file_errors_are_reported() {
    let mut s = set();
    let e = s.add_line("acl n path -m str -f does-not-exist.lst").unwrap_err();
    assert!(e.message.contains("does-not-exist.lst"), "{e}");
    s.add_line("acl opt path -m str -f opt@missing.lst a").unwrap();
}

#[test]
fn map_flag_keeps_only_the_first_column() {
    let dir = temp_dir();
    std::fs::write(dir.join("m.lst"), "/one value-one\n/two value-two\n").unwrap();
    let mut s = set();
    s.add_line("acl m path -m beg -M -f m.lst").unwrap();
    assert!(eval(&s, "m", &ctx("/one/x", "GET")));
    assert!(!eval(&s, "m", &ctx("/value-one", "GET")));
}

// --- Sample expressions -------------------------------------------------------------------------------

fn expr_value(text: &str, c: &TestCtx) -> Option<Sample<'static>> {
    let s = set();
    let e = s.expr(text).unwrap_or_else(|err| panic!("{text}: {err}"));
    let mut scratch = Scratch::default();
    e.eval(c, &mut scratch).map(|v| v.into_owned())
}

#[test]
fn sample_expression_chains_converters() {
    let c = ctx("/Path/X", "GET");
    assert_eq!(expr_value("path,lower", &c), Some(Sample::Str(Cow::Owned(b"/path/x".to_vec()))));
    assert_eq!(expr_value("path,upper,length", &c), Some(Sample::Int(7)));
}

#[test]
fn sample_expression_errors() {
    let s = set();
    assert!(s.expr("nosuch").unwrap_err().message.contains("unknown sample fetch"));
    assert!(s.expr("path,nosuchconv").unwrap_err().message.contains("unknown converter"));
    assert!(s.expr("path,lower(1)").unwrap_err().message.contains("takes no arguments"));
    assert!(s.expr("ssl_fc,ipmask(24)").is_err(), "yes or no is no address");
    assert!(s.expr("path(").is_err());
}

#[test]
fn quoted_arguments_inside_expressions() {
    // The doc's example: regsub with a comma and parentheses inside quotes.
    let c = ctx("/x", "GET");
    let v = expr_value(r#"str(foo12),regsub("(foo|bar)([0-9]+)?","\2\1",i)"#, &c);
    assert_eq!(v, Some(Sample::Str(Cow::Owned(b"12foo".to_vec()))));
}

#[test]
fn leading_zero_argument_stays_text() {
    // "0017" must reach the fetch as the string "0017", not as the integer 17.
    let c = ctx("/", "GET");
    let v = expr_value("bin(0017),hex", &c);
    assert_eq!(v, Some(Sample::Str(Cow::Owned(b"0017".to_vec()))));
}

#[test]
fn variables_in_converter_arguments() {
    let mut c = ctx("/x", "GET");
    c.vars.push(("txn.n".to_owned(), Sample::Int(10)));
    let v = expr_value("str(5),add(txn.n)", &c);
    assert_eq!(v, Some(Sample::Int(15)));
    let missing = expr_value("str(5),add(txn.none)", &c);
    assert_eq!(missing, None, "a missing variable gives a missing sample");
}

#[test]
fn address_samples_come_from_the_source() {
    let mut c = ctx("/", "GET");
    c.src = Some("10.1.2.3:99".parse().unwrap());
    let ip: IpAddr = "10.1.2.3".parse().unwrap();
    assert_eq!(expr_value("src", &c), Some(Sample::Ip(ip)));
    let mut s = set();
    s.add_line("acl inside src 10.0.0.0/8").unwrap();
    assert!(eval(&s, "inside", &c));
}

// --- ACL-specific keywords (7.1: "hdr_beg(host) www." is "hdr(host) -m beg www.") ---------------

#[test]
fn acl_specific_keywords_imply_the_method() {
    let mut s = set();
    s.add_line("acl short hdr_beg(host) www.").unwrap();
    s.add_line("acl alt1 hdr_beg(host) -m beg www.").unwrap();
    s.add_line("acl alt2 hdr(host) -m beg www.").unwrap();
    s.add_line("acl p path_beg /static /images").unwrap();
    s.add_line("acl q path_end .gif .png").unwrap();
    let c = ctx("/images/a", "GET").header("host", "www.example.com");
    assert!(eval(&s, "short", &c));
    assert!(eval(&s, "alt1", &c));
    assert!(eval(&s, "alt2", &c));
    assert!(eval(&s, "p", &c));
    assert!(eval(&s, "q", &ctx("/a/logo.png", "GET")));
    assert!(!eval(&s, "short", &ctx("/", "GET").header("host", "example.www")));
}

#[test]
fn explicit_method_overrides_the_keyword_method() {
    let mut s = set();
    s.add_line("acl over hdr_beg(host) -m end .com").unwrap();
    assert!(eval(&s, "over", &ctx("/", "GET").header("host", "a.example.com")));
    assert!(!eval(&s, "over", &ctx("/", "GET").header("host", "example.com.x")));
}

#[test]
fn converters_drop_the_keyword_method() {
    // "the default matching method from the ACL keyword is simply ignored" once a converter
    // follows: the str method of the converted output applies, so the match is exact.
    let mut s = set();
    s.add_line("acl exact hdr_beg(host),lower www.").unwrap();
    assert!(!eval(&s, "exact", &ctx("/", "GET").header("host", "www.example.com")));
    assert!(eval(&s, "exact", &ctx("/", "GET").header("host", "WWW.")));
}

#[test]
fn found_method_checks_presence_only() {
    let mut s = set();
    s.add_line("acl present hdr(x) -m found").unwrap();
    assert!(eval(&s, "present", &ctx("/", "GET").header("x", "")), "present but empty");
    assert!(!eval(&s, "present", &ctx("/", "GET")));
}

#[test]
fn network_and_resolver_flags_are_accepted() {
    let mut s = set();
    s.add_line("acl n src -n 10.0.0.0/8").unwrap();
    assert!(s.add_line("acl bad src -n example.com").is_err(), "names are never resolved");
    let mut c = ctx("/", "GET");
    c.src = Some("10.1.2.3:1".parse().unwrap());
    assert!(eval(&s, "n", &c));
}

#[test]
fn the_acl_fetch_is_true_when_every_named_acl_holds() {
    let mut s = AclSet::new();
    s.add_line("acl get method GET").unwrap();
    s.add_line("acl api path -m beg /api").unwrap();
    assert!(eval(&s, "{ acl(get,api) -m bool }", &ctx("/api", "GET")));
    assert!(!eval(&s, "{ acl(get,api) -m bool }", &ctx("/x", "GET")));
    assert!(eval(&s, "{ acl(get,!api) -m bool }", &ctx("/x", "GET")));
    assert!(!eval(&s, "{ acl(get,!api) -m bool }", &ctx("/x", "PUT")));
    let text = s.expr("acl(api)").unwrap();
    assert_eq!(text.eval(&ctx("/api", "GET"), &mut Scratch::default()), Some(Sample::Bool(true)));
    assert!(s.expr("acl(nope)").unwrap_err().to_string().contains("nope"));
    assert!(s.expr("acl()").is_err());
}

#[test]
fn req_proto_http_reads_the_bytes_of_a_tcp_client() {
    let s = AclSet::new();
    let bytes = |b: &[u8], may_change: bool| TestCtx { req_payload: Some(b.to_vec()), may_change, ..TestCtx::default() };
    let whole = bytes(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", true);
    assert!(eval(&s, "HTTP", &whole) && eval(&s, "{ req.proto_http }", &whole));
    assert!(!eval(&s, "HTTP", &bytes(b"\x16\x03\x01\x00\xa5", false)));
    // Half a head: not decided while more may come, so `!HTTP` must not reject yet.
    let half = bytes(b"GET / HTTP/1.1\r\nHo", true);
    let not_http = s.condition("!HTTP").unwrap();
    assert_eq!(not_http.eval_tri(&half, &mut Scratch::default()), uniproxy_acl::cond::Tri::Miss);
}
