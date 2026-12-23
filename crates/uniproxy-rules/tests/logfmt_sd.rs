//! The `log-format-sd` line: a value from a client cannot end the structured data (RFC 5424).

use crate::common;

use common::log::Info;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::LogFmt;

/// Renders the structured data of `text` with the values of `info`.
fn sd(text: &str, info: &Info) -> String {
    let fmt = LogFmt::compile_sd(text, &AclSet::new()).unwrap_or_else(|e| panic!("{text}: {}", e.message));
    let mut out = Vec::new();
    fmt.render_log(&TestCtx::get("/"), info, &mut Scratch::default(), &mut out);
    String::from_utf8(out).expect("utf8")
}

#[test]
fn quote_bracket_and_backslash_of_a_value_are_escaped() {
    let mut info = Info::http_example();
    info.frontend_name = Some(b"a\"b]c\\d".to_vec());
    assert_eq!(sd("[ex@1 f=\"%f\"]", &info), "[ex@1 f=\"a\\\"b\\]c\\\\d\"]");
}

#[test]
fn control_bytes_of_a_value_cannot_end_the_line() {
    let mut info = Info::http_example();
    info.frontend_name = Some(b"x\ny\x1ez".to_vec());
    let out = sd("[ex@1 f=\"%f\"]", &info);
    assert!(!out.bytes().any(|b| b < 0x20), "{out:?}");
}

#[test]
fn an_encoding_flag_does_not_turn_escaping_off() {
    // JSON output would leave `]` alone; in structured data it must be escaped.
    let mut info = Info::http_example();
    info.frontend_name = Some(b"a]b".to_vec());
    assert_eq!(sd("[ex@1 f=\"%{+json}f\"]", &info), "[ex@1 f=\"a\\]b\"]");
}

#[test]
fn a_sd_format_must_be_valid_log_format() {
    assert!(LogFmt::compile_sd("[ex@1 f=\"%{+Z}f\"]", &AclSet::new()).is_err());
}
