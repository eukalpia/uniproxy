//! Property tests: the parser and the evaluator never panic.

use crate::common;

use common::*;
use proptest::prelude::*;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::{LogFmt, Phase};

const WORDS: &[&str] = &[
    "allow",
    "deny",
    "return",
    "redirect",
    "tarpit",
    "auth",
    "set-header",
    "add-header",
    "del-header",
    "replace-header",
    "replace-value",
    "set-path",
    "set-pathq",
    "set-query",
    "set-uri",
    "set-method",
    "replace-path",
    "replace-uri",
    "set-var(txn.x)",
    "set-var-fmt(txn.y,ifgt)",
    "unset-var(txn.x)",
    "set-log-level",
    "set-status",
    "capture",
    "status",
    "content-type",
    "string",
    "lf-string",
    "file",
    "hdr",
    "code",
    "location",
    "scheme",
    "prefix",
    "drop-query",
    "append-slash",
    "set-cookie",
    "if",
    "unless",
    "{",
    "}",
    "||",
    "!",
    "-m",
    "str",
    "beg",
    "reg",
    "-i",
    "X-A",
    "x",
    "301",
    "302",
    "999",
    "%[src]",
    "%[req.hdr(x)]",
    "%{+Q}[path]",
    "%HM",
    "%%",
    "\\1",
    "(a)",
    "(",
    ")",
    "'",
    "\"",
    "\\",
    "#",
    "%",
    "%[",
    "%{",
    "req.hdr(x)",
    "path_beg",
    "/a",
    "http://h/",
    "*",
    "",
    "-",
];

fn rule_line() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(WORDS), 0..8).prop_map(|w| w.join(" "))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn parser_never_panics_on_arbitrary_text(text in "\\PC{0,120}") {
        let _ = parse(Phase::Request, &[text.as_str()]);
        let _ = parse(Phase::Response, &[text.as_str()]);
        let _ = parse(Phase::AfterResponse, &[text.as_str()]);
    }

    #[test]
    fn parser_never_panics_on_rule_like_lines(line in rule_line()) {
        for phase in [Phase::Request, Phase::Response, Phase::AfterResponse] {
            let _ = parse(phase, &[line.as_str()]);
        }
    }

    #[test]
    fn evaluation_never_panics(
        lines in prop::collection::vec(rule_line(), 1..6),
        url in "\\PC{0,40}",
        hval in "\\PC{0,40}",
    ) {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        for phase in [Phase::Request, Phase::Response] {
            if let Ok(rs) = parse(phase, &refs) {
                let mut ctx = TestCtx::get(&url).header("X", &hval).header("Host", "h");
                ctx.status = Some(200);
                ctx.res_headers.push((b"X".to_vec(), hval.as_bytes().to_vec()));
                let _ = run(&rs, &ctx);
            }
        }
    }

    #[test]
    fn log_format_never_panics_and_never_emits_line_breaks(text in "\\PC{0,60}", value in "\\PC{0,40}") {
        let ctx = TestCtx::get("/p").header("X", &value);
        if let Ok(fmt) = LogFmt::compile(&text, &uniproxy_acl::cond::AclSet::new(), true) {
            let mut out = Vec::new();
            fmt.render(&ctx, &uniproxy_rules::logfmt::RuleInfo(&ctx), &mut uniproxy_acl::conv::Scratch::default(), &mut out);
            prop_assert!(!out.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0));
        }
    }
}
