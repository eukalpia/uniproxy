//! Log-format strings (configuration.txt 8.2.6) as used by action values.

mod common;

use common::request;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::LogFmt;

fn render(text: &str, ctx: &TestCtx) -> String {
    let fmt = LogFmt::compile(text, &AclSet::new(), true).unwrap_or_else(|e| panic!("{text}: {e}"));
    let mut out = Vec::new();
    fmt.render(ctx, &mut Scratch::default(), &mut out);
    String::from_utf8(out).expect("utf8")
}

fn compile_err(text: &str) -> (usize, String) {
    match LogFmt::compile(text, &AclSet::new(), false) {
        Ok(_) => panic!("{text} should not compile"),
        Err(e) => (e.offset, e.message),
    }
}

#[test]
fn literal_text_and_percent_escape() {
    assert_eq!(render("plain text", &request()), "plain text");
    assert_eq!(render("100%%", &request()), "100%");
    assert_eq!(render("", &request()), "");
}

#[test]
fn client_and_frontend_aliases() {
    let ctx = request();
    assert_eq!(render("%ci:%cp", &ctx), "192.0.2.1:40000");
    assert_eq!(render("%fi:%fp", &ctx), "198.51.100.1:80");
    assert_eq!(render("%ci%cp", &ctx), "192.0.2.140000");
}

#[test]
fn request_aliases() {
    let ctx = request();
    assert_eq!(render("%HM", &ctx), "GET");
    assert_eq!(render("%HU", &ctx), "/a/b?x=1");
    assert_eq!(render("%HP", &ctx), "/a/b");
    assert_eq!(render("%HPO", &ctx), "/a/b");
    assert_eq!(render("%HQ", &ctx), "?x=1");
    assert_eq!(render("%HV", &ctx), "HTTP/1.1");
    let bare = TestCtx::get("/a");
    assert_eq!(render("%HQ|%HP", &bare), "|/a");
}

#[test]
fn absolute_form_uri_aliases_split_scheme_and_authority() {
    let ctx = TestCtx::get("http://h.example:8080/p/q?z=1");
    assert_eq!(render("%HP", &ctx), "http://h.example:8080/p/q");
    assert_eq!(render("%HPO", &ctx), "/p/q");
    assert_eq!(render("%HQ", &ctx), "?z=1");
}

#[test]
fn sample_expressions_render_by_type() {
    let ctx = request();
    assert_eq!(render("%[src]", &ctx), "192.0.2.1");
    assert_eq!(render("%[src_port]", &ctx), "40000");
    assert_eq!(render("%[req.hdr_cnt]", &ctx), "2");
    assert_eq!(render("%[ssl_fc]", &ctx), "0");
    assert_eq!(render("%[path]-%[query]", &ctx), "/a/b-x=1");
    assert_eq!(render("%[req.hdr(user-agent)]", &ctx), "t/1");
}

#[test]
fn missing_sample_renders_as_nothing() {
    assert_eq!(render("[%[req.hdr(missing)]]", &request()), "[]");
}

#[test]
fn quote_flag_wraps_and_escapes() {
    let ctx = request().header("X-Q", "a\"b\\c");
    assert_eq!(render("%{+Q}[req.hdr(x-q)]", &ctx), "\"a\\\"b\\\\c\"");
    assert_eq!(render("%{+Q}[src]", &ctx), "\"192.0.2.1\"");
}

#[test]
fn control_characters_are_encoded_as_percent_hex() {
    let ctx = TestCtx::get("/x").header("X-C", "a\r\nb\0c\td\x7f");
    assert_eq!(render("%[req.hdr(x-c)]", &ctx), "a%0D%0Ab%00c\td%7F");
    assert_eq!(render("lit\r\n", &ctx), "lit%0D%0A");
}

#[test]
fn render_appends_to_the_output_buffer() {
    let fmt = LogFmt::compile("[%HM]", &AclSet::new(), false).expect("compiles");
    let mut out = b"prefix:".to_vec();
    fmt.render(&request(), &mut Scratch::default(), &mut out);
    assert_eq!(out, b"prefix:[GET]");
}

#[test]
fn backreferences_only_with_backrefs_enabled() {
    let with = LogFmt::compile("a\\1", &AclSet::new(), true).expect("compiles");
    assert_eq!(with.max_backref(), Some(1));
    let without = LogFmt::compile("a\\1", &AclSet::new(), false).expect("compiles");
    assert_eq!(without.max_backref(), None);
    let mut out = Vec::new();
    without.render(&request(), &mut Scratch::default(), &mut out);
    assert_eq!(out, b"a\\1");
}

#[test]
fn unsupported_aliases_are_errors_with_their_offset() {
    let (offset, msg) = compile_err("ab %H");
    assert_eq!(offset, 3);
    assert_eq!(msg, "not implemented yet: log-format alias %H");
    for alias in ["%T", "%Ts", "%ID", "%Tl"] {
        let (_, msg) = compile_err(alias);
        assert!(
            msg.starts_with("not implemented yet: log-format alias"),
            "{alias}: {msg}"
        );
    }
}

#[test]
fn unknown_alias_truncated_item_and_flags() {
    let (offset, msg) = compile_err("x %zz");
    assert_eq!(offset, 2);
    assert_eq!(msg, "unknown log-format alias %zz");
    let (offset, msg) = compile_err("abc%");
    assert_eq!(offset, 3);
    assert_eq!(msg, "truncated '%' item");
    let (_, msg) = compile_err("%{+X}HM");
    assert_eq!(msg, "unsupported log-format flag 'X'");
    let (_, msg) = compile_err("%(name)HM");
    assert!(msg.contains("named"), "{msg}");
}

#[test]
fn sample_expression_errors_carry_the_item_offset() {
    let (offset, msg) = compile_err("abc %[nosuch]");
    assert_eq!(offset, 4);
    assert_eq!(msg, "unknown sample fetch 'nosuch'");
    let (offset, _) = compile_err("%[src");
    assert_eq!(offset, 0);
}
