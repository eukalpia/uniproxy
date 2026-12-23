//! Property: rendering a compiled log format never panics, whatever the format and the values.

use crate::common;

use common::log::Info;
use proptest::prelude::*;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::RuleInfo;

/// Characters that make up formats: items, flags, brackets, quotes, and controls.
fn format_text() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        Just("%".to_owned()),
        Just("%%".to_owned()),
        Just("%{+Q}".to_owned()),
        Just("%{-X,+E}".to_owned()),
        Just("%{+json,+utf8}".to_owned()),
        Just("%(n:str)".to_owned()),
        Just("%(a-b)".to_owned()),
        Just("%[".to_owned()),
        Just("%[src,hex]".to_owned()),
        Just("]".to_owned()),
        Just("{".to_owned()),
        Just("}".to_owned()),
        Just("\\".to_owned()),
        Just("\\1".to_owned()),
        Just("\"".to_owned()),
        Just("\r\n\0\t".to_owned()),
        Just(" ".to_owned()),
        Just("é".to_owned()),
        proptest::sample::select(vec![
            "ci", "cp", "fi", "fp", "bi", "bp", "si", "sp", "t", "tr", "trg", "trl", "T", "Tl",
            "Ts", "ms", "f", "ft", "b", "s", "H", "ID", "pid", "lc", "rt", "ST", "B", "U", "ac",
            "fc", "bc", "sc", "rc", "sq", "bq", "hr", "hrl", "hs", "hsl", "HM", "HP", "HPO", "HQ",
            "HU", "HV", "r", "CC", "CS", "ts", "tsc", "sslc", "sslv", "Th", "Ti", "TR", "Tw", "Tc",
            "Tr", "Ta", "Td", "Tt", "Tu", "Tq", "o", "OG", "zz",
        ])
        .prop_map(|a| format!("%{a}")),
    ];
    proptest::collection::vec(piece, 0..12).prop_map(|v| v.concat())
}

fn value_bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..24)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn rendering_never_panics(text in format_text(), a in value_bytes(), b in value_bytes(), n in any::<i64>()) {
        let Ok(fmt) = LogFmt::compile(&text, &AclSet::new(), true) else {
            return Ok(());
        };
        let mut info = Info::http_example();
        info.uri = Some(a.clone());
        info.method = Some(b.clone());
        info.frontend_name = Some(b.clone());
        info.request_cookie = Some(a.clone());
        info.req_caps = vec![Some(a.clone()), None, Some(b.clone())];
        info.resp_caps = vec![None];
        info.timers.queue = Some(n);
        info.retries = Some(n as u32);
        info.status = Some(n as u32);
        let mut ctx = TestCtx::get("/x");
        ctx.url = Some(a.clone());
        ctx.headers.push((b"x".to_vec(), b.clone()));
        let mut scratch = Scratch::default();
        let mut out = Vec::new();
        fmt.render(&ctx, &RuleInfo(&ctx), &mut scratch, &mut out);
        // Rule fields: header escapes, so only a tab may be a control byte.
        prop_assert!(!out.iter().any(|&c| (c < 0x20 && c != b'\t') || c == 0x7f), "{out:?}");
        out.clear();
        fmt.render_log(&ctx, &info, &mut scratch, &mut out);
        // Log output never carries a raw control byte or DEL, so a value cannot end a line.
        prop_assert!(!out.iter().any(|&c| c < 0x20 || c == 0x7f), "{out:?}");
    }
}
