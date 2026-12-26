#![no_main]

//! Rule texts, from random lines and from keywords with arguments, parsed for a phase and run on a
//! request. What the rules write (the method, the URI, the headers and a redirect's Location) has no
//! CR, LF or NUL, and no space where none may be. A rendered access-log line is one line.

use libfuzzer_sys::fuzz_target;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::logfmt::RuleInfo;
use uniproxy_rules::{Edits, LogFmt, Phase, Pos, RuleSet, Verdict};

const KEYWORDS: [&str; 24] = [
    "set-header", "add-header", "del-header", "replace-header", "replace-value", "set-path", "set-query",
    "set-uri", "set-method", "replace-path", "replace-uri", "redirect", "return", "deny", "set-var",
    "set-var-fmt", "set-status", "set-log-level", "capture", "allow", "set-src", "set-dst", "set-timeout", "set-priority-class",
    "set-bandwidth-limit",
];
const WORDS: [&str; 24] = [
    "x-h", "value", "%[req.hdr(host)]", "%[path]", "%[method]", "%[url]", "/x", "http://h/%[path]", "301",
    "200", "location", "if", "unless", "%[var(txn.a)]", "%[src]", "%[req.hdr(x-h)]", "%[capture.req.hdr(0)]",
    "-m", "reg", "-i", "/(a)/\\1", "'", "\"", "%%",
];

/// The rule lines of the input: a line with a leading high byte is taken as it is, any other becomes a
/// keyword with arguments chosen from the table.
fn lines_of(data: &[u8]) -> Vec<String> {
    data.split(|&b| b == b'\n')
        .map(|chunk| match chunk.split_first() {
            Some((&b, rest)) if b >= 0x80 => String::from_utf8_lossy(rest).into_owned(),
            Some((&b, rest)) => {
                let mut line = KEYWORDS[usize::from(b) % KEYWORDS.len()].to_owned();
                for &a in rest.iter().take(4) {
                    line.push(' ');
                    line.push_str(WORDS[usize::from(a) % WORDS.len()]);
                }
                line
            }
            None => String::new(),
        })
        .collect()
}

fn no_control(bytes: &[u8], what: &str) {
    assert!(!bytes.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0), "{what} has a CR, LF or NUL: {bytes:?}");
}

fn no_space(bytes: &[u8], what: &str) {
    assert!(!bytes.iter().any(|&b| b == b' ' || b == b'\t'), "{what} has a space: {bytes:?}");
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, text)) = data.split_first() else { return };
    let phase = if flags & 1 == 0 { Phase::Request } else { Phase::Response };
    let owned = lines_of(text);
    let lines: Vec<(&str, Pos)> = owned.iter().map(|l| (l.as_str(), Pos { file: "fuzz".into(), line: 1 })).collect();
    let acls = AclSet::new();

    let value = String::from_utf8_lossy(text).replace(['\n', '\r', '\0'], "");
    let ctx = TestCtx::get("/a/b;c?x=1&y=2").header("host", "h.example").header("x-h", &value);
    if let Ok(rules) = RuleSet::parse(&lines, &acls, phase) {
        let mut edits = Edits::default();
        let verdict = rules.eval(&ctx, &mut Scratch::default(), &mut edits);
        if let Some(uri) = edits.uri() {
            no_control(uri, "the URI");
            no_space(uri, "the URI");
        }
        if let Some(method) = edits.method() {
            no_control(method, "the method");
            no_space(method, "the method");
        }
        for headers in [edits.request_headers(), edits.response_headers()].into_iter().flatten() {
            for (name, value) in headers {
                no_control(name, "a header name");
                no_space(name, "a header name");
                no_control(value, "a header value");
            }
        }
        if let Verdict::Respond(reply) = verdict {
            for (name, value) in &reply.headers {
                no_control(name, "a reply header name");
                no_space(name, "a reply header name");
                no_control(value, "a reply header value (a Location, say)");
            }
        }
    }

    // The access-log format of the same text: one line.
    if let Ok(fmt) = LogFmt::compile_log(&String::from_utf8_lossy(text), &acls) {
        let mut out = Vec::new();
        fmt.render_log(&ctx, &RuleInfo(&ctx), &mut Scratch::default(), &mut out);
        assert!(out.iter().all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f)), "an access-log line with a control byte: {out:?}");
    }
});
