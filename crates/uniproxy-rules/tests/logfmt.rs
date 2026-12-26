//! Log-format strings (configuration.txt 8.2.6): rule fields (`render`) and access logs
//! (`render_log`). Built-in formats are in `logfmt_builtin.rs`.

use crate::common;

use common::log::Info;
use common::request;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::{TestCtx, Timers};
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::{LogTime, RuleInfo};

/// Renders a rule field: header style (`%XX` escapes), values from the rule context.
fn render(text: &str, ctx: &TestCtx) -> String {
    let fmt = LogFmt::compile(text, &AclSet::new(), true).unwrap_or_else(|e| panic!("{text}: {e}"));
    let mut out = Vec::new();
    fmt.render(ctx, &RuleInfo(ctx), &mut Scratch::default(), &mut out);
    String::from_utf8(out).expect("utf8")
}

/// Renders an access-log line: log style (`#XX` escapes), values from `info`.
fn log(text: &str, info: &Info, ctx: &TestCtx) -> String {
    let fmt =
        LogFmt::compile(text, &AclSet::new(), false).unwrap_or_else(|e| panic!("{text}: {e}"));
    let mut out = Vec::new();
    fmt.render_log(ctx, info, &mut Scratch::default(), &mut out);
    String::from_utf8(out).expect("utf8")
}

/// The same, as raw bytes.
fn log_bytes(text: &str, info: &Info, ctx: &TestCtx) -> Vec<u8> {
    let fmt =
        LogFmt::compile(text, &AclSet::new(), false).unwrap_or_else(|e| panic!("{text}: {e}"));
    let mut out = Vec::new();
    fmt.render_log(ctx, info, &mut Scratch::default(), &mut out);
    out
}

fn compile_err(text: &str) -> (usize, String) {
    match LogFmt::compile(text, &AclSet::new(), false) {
        Ok(_) => panic!("{text} should not compile"),
        Err(e) => (e.offset, e.message),
    }
}

/// The HTTP example of 8.2.3 with a request target `uri`.
fn with_uri(uri: &str) -> Info {
    Info {
        uri: Some(uri.as_bytes().to_vec()),
        ..Info::http_example()
    }
}

fn http() -> Info {
    Info::http_example()
}

fn ctx() -> TestCtx {
    TestCtx::get("/index.html")
}

// ---------------------------------------------------------------- rule fields (unchanged)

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
fn rule_fields_keep_header_style_for_aliases() {
    let ctx = TestCtx::get("/a\r\nb\0c\td\x7f\u{e9}#\"");
    assert_eq!(render("%HU", &ctx), "/a%0D%0Ab%00c\td%7F\u{e9}#\"");
}

#[test]
fn render_appends_to_the_output_buffer() {
    let fmt = LogFmt::compile("[%HM]", &AclSet::new(), false).expect("compiles");
    let mut out = b"prefix:".to_vec();
    fmt.render(
        &request(),
        &RuleInfo(&request()),
        &mut Scratch::default(),
        &mut out,
    );
    assert_eq!(out, b"prefix:[GET]");
}

#[test]
fn backreferences_only_with_backrefs_enabled() {
    let with = LogFmt::compile("a\\1", &AclSet::new(), true).expect("compiles");
    assert_eq!(with.max_backref(), Some(1));
    let without = LogFmt::compile("a\\1", &AclSet::new(), false).expect("compiles");
    assert_eq!(without.max_backref(), None);
    let ctx = request();
    let mut out = Vec::new();
    without.render(&ctx, &RuleInfo(&ctx), &mut Scratch::default(), &mut out);
    assert_eq!(out, b"a\\1");
}

#[test]
fn unknown_alias_truncated_item_and_flags() {
    let (offset, msg) = compile_err("x %zz");
    assert_eq!(offset, 2);
    assert_eq!(msg, "unknown log-format alias %zz");
    let (offset, msg) = compile_err("abc%");
    assert_eq!(offset, 3);
    assert_eq!(msg, "truncated '%' item");
    let (_, msg) = compile_err("%{+Z}HM");
    assert_eq!(msg, "unsupported log-format flag 'Z'");
    let (_, msg) = compile_err("%{+M");
    assert_eq!(msg, "missing '}' in log-format flags");
}

#[test]
fn sample_expression_errors_carry_the_item_offset() {
    let (offset, msg) = compile_err("abc %[nosuch]");
    assert_eq!(offset, 4);
    assert_eq!(msg, "unknown sample fetch 'nosuch'");
    let (offset, _) = compile_err("%[src");
    assert_eq!(offset, 0);
}

// ---------------------------------------------------------------- every alias of 8.2.6

#[test]
fn accept_and_request_dates_in_gmt_and_local_time() {
    let info = http();
    let ctx = ctx();
    assert_eq!(log("%t", &info, &ctx), "06/Feb/2009:12:14:14.655");
    assert_eq!(log("%tr", &info, &ctx), "06/Feb/2009:12:14:14.655");
    assert_eq!(log("%T", &info, &ctx), "06/Feb/2009:12:14:14 +0000");
    assert_eq!(log("%trg", &info, &ctx), "06/Feb/2009:12:14:14 +0000");
    assert_eq!(log("%Tl", &info, &ctx), "06/Feb/2009:12:14:14 +0000");
    assert_eq!(log("%trl", &info, &ctx), "06/Feb/2009:12:14:14 +0000");
    assert_eq!(log("%Ts", &info, &ctx), "1233922454");
    assert_eq!(log("%ms", &info, &ctx), "655");
}

#[test]
fn local_time_uses_the_offset_from_log_info() {
    let ctx = ctx();
    let east = Info {
        local_utc_offset: 7200,
        ..http()
    };
    assert_eq!(log("%t", &east, &ctx), "06/Feb/2009:14:14:14.655");
    assert_eq!(log("%tr", &east, &ctx), "06/Feb/2009:14:14:14.655");
    assert_eq!(log("%Tl", &east, &ctx), "06/Feb/2009:14:14:14 +0200");
    assert_eq!(log("%trl", &east, &ctx), "06/Feb/2009:14:14:14 +0200");
    assert_eq!(log("%T", &east, &ctx), "06/Feb/2009:12:14:14 +0000");
    let west = Info {
        local_utc_offset: -18000,
        ..http()
    };
    assert_eq!(log("%Tl", &west, &ctx), "06/Feb/2009:07:14:14 -0500");
    assert_eq!(log("%t", &west, &ctx), "06/Feb/2009:07:14:14.655");
}

#[test]
fn extreme_timestamps_render_without_overflow() {
    let ctx = ctx();
    for secs in [i64::MAX, i64::MIN, i64::MAX - 3600] {
        let info = Info {
            accept_date: Some(LogTime { secs, millis: 999 }),
            local_utc_offset: 3600,
            ..Info::empty()
        };
        for text in ["%t", "%T", "%Tl", "%Ts"] {
            let _ = log(text, &info, &ctx);
        }
    }
}

#[test]
fn dates_at_the_epoch_and_around_leap_days() {
    let ctx = ctx();
    let epoch = Info {
        accept_date: Some(LogTime { secs: 0, millis: 5 }),
        ..Info::empty()
    };
    assert_eq!(log("%t", &epoch, &ctx), "01/Jan/1970:00:00:00.005");
    assert_eq!(log("%T", &epoch, &ctx), "01/Jan/1970:00:00:00 +0000");
    assert_eq!(log("%Ts", &epoch, &ctx), "0");
    let leap = Info {
        accept_date: Some(LogTime {
            secs: 1_709_251_199,
            millis: 0,
        }),
        ..Info::empty()
    };
    assert_eq!(log("%t", &leap, &ctx), "29/Feb/2024:23:59:59.000");
    let march = Info {
        accept_date: Some(LogTime {
            secs: 951_868_800,
            millis: 999,
        }),
        ..Info::empty()
    };
    assert_eq!(log("%t", &march, &ctx), "01/Mar/2000:00:00:00.999");
}

#[test]
fn request_aliases_split_the_request_target() {
    let ctx = ctx();
    let info = with_uri("/a/b?x=1");
    assert_eq!(log("%HM", &info, &ctx), "GET");
    assert_eq!(log("%HU", &info, &ctx), "/a/b?x=1");
    assert_eq!(log("%HP", &info, &ctx), "/a/b");
    assert_eq!(log("%HPO", &info, &ctx), "/a/b");
    assert_eq!(log("%HQ", &info, &ctx), "?x=1");
    assert_eq!(log("%HV", &info, &ctx), "HTTP/1.1");
    assert_eq!(log("%r", &info, &ctx), "GET /a/b?x=1 HTTP/1.1");
    let abs = with_uri("http://h.example:8080/p/q?z=1");
    assert_eq!(log("%HP", &abs, &ctx), "http://h.example:8080/p/q");
    assert_eq!(log("%HPO", &abs, &ctx), "/p/q");
    assert_eq!(log("%HQ", &abs, &ctx), "?z=1");
}

#[test]
fn request_query_without_question_mark_is_empty() {
    let ctx = ctx();
    let info = with_uri("/index.html");
    assert_eq!(log("%HQ", &info, &ctx), "");
    assert_eq!(log("%{+M}HQ", &info, &ctx), "-");
    assert_eq!(log("%HQ|%HP", &info, &ctx), "|/index.html");
}

#[test]
fn connection_aliases_print_addresses_and_ports() {
    let ctx = ctx();
    let info = http();
    assert_eq!(log("%ci", &info, &ctx), "10.0.1.2");
    assert_eq!(log("%cp", &info, &ctx), "33317");
    assert_eq!(log("%fi", &info, &ctx), "198.51.100.1");
    assert_eq!(log("%fp", &info, &ctx), "80");
    assert_eq!(log("%bi", &info, &ctx), "203.0.113.5");
    assert_eq!(log("%bp", &info, &ctx), "40001");
    assert_eq!(log("%si", &info, &ctx), "10.0.3.31");
    assert_eq!(log("%sp", &info, &ctx), "8000");
    assert_eq!(
        log("%ci:%cp [%tr] %ft", &info, &ctx),
        "10.0.1.2:33317 [06/Feb/2009:12:14:14.655] http-in"
    );
}

#[test]
fn names_ids_and_counters() {
    let ctx = ctx();
    let info = http();
    assert_eq!(log("%f", &info, &ctx), "http-in");
    assert_eq!(log("%ft", &info, &ctx), "http-in");
    assert_eq!(log("%b", &info, &ctx), "static");
    assert_eq!(log("%s", &info, &ctx), "srv1");
    assert_eq!(log("%H", &info, &ctx), "lb-01");
    assert_eq!(log("%ID", &info, &ctx), "00001-u");
    assert_eq!(log("%pid", &info, &ctx), "14389");
    assert_eq!(log("%lc", &info, &ctx), "42");
    assert_eq!(log("%rt", &info, &ctx), "7");
    assert_eq!(log("%OG", &info, &ctx), "txn_close");
    assert_eq!(log("%ST %B %U", &info, &ctx), "200 2750 96");
    assert_eq!(
        log("%ac/%fc/%bc/%sc/%rc %sq/%bq", &info, &ctx),
        "1/1/1/1/0 0/0"
    );
}

#[test]
fn timers_of_the_http_example() {
    let ctx = ctx();
    let info = http();
    assert_eq!(
        log("%Th %Ti %TR %Tw %Tc %Tr %Ta %Td %Tt %Tu %Tq", &info, &ctx),
        "0 0 10 0 30 69 109 0 109 109 10"
    );
    assert_eq!(log("%TR/%Tw/%Tc/%Tr/%Ta", &info, &ctx), "10/0/30/69/109");
}

#[test]
fn termination_states_and_cookies() {
    let ctx = ctx();
    let info = http();
    assert_eq!(log("%ts", &info, &ctx), "--");
    assert_eq!(log("%tsc", &info, &ctx), "----");
    assert_eq!(log("%CC %CS", &info, &ctx), "- -");
    assert_eq!(log("%hr %hs", &info, &ctx), "{1wt.eu} {}");
    assert_eq!(log("%hrl|%hsl", &info, &ctx), "1wt.eu|-");
}

#[test]
fn termination_cookie_part_is_printed_as_given() {
    let ctx = ctx();
    let info = Info {
        term_state: Some(*b"cH"),
        term_cookie: Some(*b"VI"),
        ..http()
    };
    assert_eq!(log("%ts|%tsc", &info, &ctx), "cH|cHVI");
}

#[test]
fn tls_aliases_and_the_tls_frontend_suffix() {
    let ctx = ctx();
    assert_eq!(log("%sslc|%sslv", &http(), &ctx), "-|-");
    let tls = Info::https_example();
    assert_eq!(log("%ft", &tls, &ctx), "https-in~");
    assert_eq!(
        log("%sslv/%sslc", &tls, &ctx),
        "TLSv1.3/TLS_AES_256_GCM_SHA384"
    );
}

#[test]
fn partial_log_marks_unfinished_values_with_plus() {
    let ctx = ctx();
    let info = Info {
        partial: true,
        ..http()
    };
    assert_eq!(
        log("%Ta %Tt %Tu %B %U %Tw", &info, &ctx),
        "+109 +109 +109 +2750 96 0"
    );
}

#[test]
fn redispatch_prefixes_retries_with_plus() {
    let ctx = ctx();
    let info = Info {
        retries: Some(2),
        redispatched: true,
        ..http()
    };
    assert_eq!(log("%rc", &info, &ctx), "+2");
    let plain = Info {
        retries: Some(2),
        ..http()
    };
    assert_eq!(log("%rc", &plain, &ctx), "2");
}

#[test]
fn unknown_timers_print_minus_one() {
    let ctx = ctx();
    assert_eq!(
        log(
            "%Th %Ti %TR %Tw %Tc %Tr %Ta %Td %Tt %Tu %Tq",
            &Info::empty(),
            &ctx
        ),
        "-1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1"
    );
    let negative = Info {
        timers: Timers { queue: Some(-1), ..Timers::default() },
        ..http()
    };
    assert_eq!(log("%Tw", &negative, &ctx), "-1");
}

// ---------------------------------------------------------------- flags

#[test]
fn hex_flag_on_addresses_ports_and_counters() {
    let ctx = ctx();
    let info = http();
    assert_eq!(log("%{+X}ci", &info, &ctx), "0A000102");
    assert_eq!(log("%{+X}cp", &info, &ctx), "8225");
    assert_eq!(log("%{+X}fi:%{+X}fp", &info, &ctx), "C6336401:0050");
    assert_eq!(log("%{+X}Ts", &info, &ctx), "498C2996");
    assert_eq!(log("%{+X}ms", &info, &ctx), "28F");
    assert_eq!(log("%{+X}pid", &info, &ctx), "3835");
    assert_eq!(log("%{+X}rt", &info, &ctx), "0007");
    assert_eq!(log("%{+X}lc", &info, &ctx), "002A");
    let v6 = Info {
        client_addr: Some("[2001:db8::1]:443".parse().expect("addr")),
        ..http()
    };
    assert_eq!(
        log("%{+X}ci", &v6, &ctx),
        format!("20010DB8{}0001", "0".repeat(20))
    );
}

#[test]
fn quote_flag_quotes_text_but_not_numbers_or_dates() {
    let ctx = ctx();
    let info = http();
    assert_eq!(log("%{+Q}ci", &info, &ctx), "\"10.0.1.2\"");
    assert_eq!(log("%{+Q}cp", &info, &ctx), "33317");
    assert_eq!(log("%{+Q}HU", &info, &ctx), "\"/index.html\"");
    assert_eq!(log("%{+Q}ts", &info, &ctx), "--");
    assert_eq!(log("%{+Q}trg", &info, &ctx), "06/Feb/2009:12:14:14 +0000");
    assert_eq!(log("%{+Q}ft", &info, &ctx), "\"http-in\"");
    assert_eq!(log("%{+Q}hr", &info, &ctx), "\"{1wt.eu}\"");
    assert_eq!(log("%{+Q}r", &info, &ctx), "\"GET /index.html HTTP/1.1\"");
    assert_eq!(log("%{+Q}ST", &info, &ctx), "200");
}

#[test]
fn quote_flag_escapes_quotes_inside_the_value() {
    let ctx = ctx();
    let info = with_uri("/a\"b");
    assert_eq!(log("%{+Q}HU", &info, &ctx), "\"/a#22b\"");
    let rule = TestCtx::get("/a\"b");
    assert_eq!(render("%{+Q}HU", &rule), "\"/a\\\"b\"");
}

#[test]
fn flags_apply_to_one_item_and_can_be_removed() {
    let ctx = ctx();
    let info = http();
    assert_eq!(log("%{+Q}ci %{-Q}ci", &info, &ctx), "\"10.0.1.2\" 10.0.1.2");
    assert_eq!(log("%{+Q}o%{-Q}ci %cp", &info, &ctx), "10.0.1.2 33317");
}

#[test]
fn o_item_sets_flags_for_the_items_after_it() {
    let ctx = ctx();
    let info = http();
    assert_eq!(
        log("%ci %{+Q}o%ci %cp", &info, &ctx),
        "10.0.1.2 \"10.0.1.2\" 33317"
    );
    assert_eq!(
        log("%{+Q}o%ci %{-Q}o%ci", &info, &ctx),
        "\"10.0.1.2\" 10.0.1.2"
    );
    assert_eq!(log("%{+Q}o%{+X}ci", &info, &ctx), "0A000102");
}

#[test]
fn unsigned_flags_are_ignored_like_haproxy() {
    let ctx = ctx();
    assert_eq!(log("%{Q}ci", &http(), &ctx), "10.0.1.2");
    let (_, msg) = compile_err("%{+Z}ci");
    assert_eq!(msg, "unsupported log-format flag 'Z'");
}

#[test]
fn mandatory_flag_prints_dash_for_an_empty_value() {
    let ctx = ctx();
    let info = with_uri("/index.html");
    assert_eq!(log("%{+M}HQ", &info, &ctx), "-");
    assert_eq!(log("%{+M}HQ|%HP", &info, &ctx), "-|/index.html");
}

#[test]
fn e_flag_escapes_quote_backslash_and_bracket() {
    let ctx = ctx();
    let info = with_uri("/a\"b]c\\d");
    assert_eq!(log("%{+E}HU", &info, &ctx), "/a\\\"b\\]c\\\\d");
    assert_eq!(log("%HU", &info, &ctx), "/a#22b]c\\d");
}

// ---------------------------------------------------------------- missing values

#[test]
fn missing_values_print_a_dash() {
    let ctx = ctx();
    let info = Info::empty();
    assert_eq!(
        log("%ci %cp %fi %fp %bi %bp %si %sp", &info, &ctx),
        "- - - - - - - -"
    );
    assert_eq!(
        log("%t %tr %T %trg %Tl %trl %Ts %ms", &info, &ctx),
        "- - - - - - - -"
    );
    assert_eq!(
        log("%f %ft %b %s %H %ID %sslc %sslv %OG", &info, &ctx),
        "- - - - - - - - -"
    );
    assert_eq!(
        log("%B %U %ac %fc %bc %sc %rc %sq %bq", &info, &ctx),
        "- - - - - - - - -"
    );
    // Those who read the log of HAProxy know a request without an answer by this.
    assert_eq!(log("%ST", &info, &ctx), "-1");
    assert_eq!(log("%CC %CS", &info, &ctx), "- -");
    assert_eq!(
        log("%r %HM %HU %HP %HPO %HQ %HV", &info, &ctx),
        "- - - - - - -"
    );
    assert_eq!(log("%pid %lc %rt", &info, &ctx), "- - -");
    assert_eq!(log("%ts %tsc", &info, &ctx), "-- ----");
}

#[test]
fn missing_captures_are_nothing_when_not_configured() {
    let ctx = ctx();
    let info = Info::empty();
    assert_eq!(log("[%hr][%hs][%hrl][%hsl]", &info, &ctx), "[][][][]");
}

#[test]
fn quoted_missing_values_print_empty_quotes_and_numbers_print_a_dash() {
    let ctx = ctx();
    let info = Info::empty();
    assert_eq!(log("%{+Q}ci %{+Q}HM %{+Q}B", &info, &ctx), "\"\" \"\" -");
    assert_eq!(log("%{+Q}Tw", &info, &ctx), "-1");
}

#[test]
fn missing_log_samples_print_a_dash() {
    let ctx = ctx();
    assert_eq!(
        log("[%[fc_err]][%[ssl_fc_sni]]", &Info::empty(), &ctx),
        "[-][-]"
    );
}

#[test]
fn missing_capture_slot_is_a_dash_or_empty_quotes() {
    let ctx = ctx();
    let info = Info {
        resp_caps: vec![None, Some(b"x".to_vec())],
        ..http()
    };
    assert_eq!(log("%hsl", &info, &ctx), "- x");
    assert_eq!(log("%{+Q}hsl", &info, &ctx), "\"\" \"x\"");
    assert_eq!(log("%hs", &info, &ctx), "{|x}");
}

// ---------------------------------------------------------------- escaping and injection

#[test]
fn log_values_escape_every_control_byte_and_high_byte() {
    let ctx = ctx();
    let info = with_uri("/a\r\nb\0c\td\x7f\u{e9}#\"");
    assert_eq!(log("%HU", &info, &ctx), "/a#0D#0Ab#00c#09d#7F#C3#A9#23#22");
}

#[test]
fn log_values_cannot_end_a_line() {
    let ctx = ctx();
    let info = Info {
        method: Some(b"GET\nX".to_vec()),
        uri: Some(b"/\r\n2009 injected".to_vec()),
        ..http()
    };
    let line = log_bytes("%HM %HU", &info, &ctx);
    assert!(!line.iter().any(|&b| b < 0x20 || b == 0x7f), "{line:?}");
}

#[test]
fn literal_control_characters_are_escaped_in_log_style() {
    let fmt = LogFmt::compile("a\r\nb\tc", &AclSet::new(), false).expect("compiles");
    let mut out = Vec::new();
    fmt.render_log(&ctx(), &http(), &mut Scratch::default(), &mut out);
    assert_eq!(out, b"a#0D#0Ab#09c");
}

#[test]
fn captures_escape_with_the_header_map() {
    let ctx = ctx();
    let info = Info {
        req_caps: vec![Some(b"a|b{c}".to_vec())],
        ..http()
    };
    assert_eq!(log("%hr", &info, &ctx), "{a#7Cb#7Bc#7D}");
}

#[test]
fn cookies_are_escaped() {
    let ctx = ctx();
    let info = Info {
        request_cookie: Some(b"sid=x\r\ny".to_vec()),
        ..http()
    };
    assert_eq!(log("%CC", &info, &ctx), "sid=x#0D#0Ay");
}

#[test]
fn json_string_escapes_quotes_backslashes_and_controls() {
    let ctx = ctx();
    let info = with_uri("/a\"\\b\n\u{1}\u{7f}");
    assert_eq!(
        log("%{+json}HU", &info, &ctx),
        "\"/a\\\"\\\\b\\n\\u0001\\u007F\""
    );
}

#[test]
fn json_utf8_passes_valid_sequences_only_with_the_utf8_flag() {
    let ctx = ctx();
    let info = with_uri("\u{e9}");
    assert_eq!(log("%{+json}HU", &info, &ctx), "\"\\u00C3\\u00A9\"");
    assert_eq!(log("%{+json,+utf8}HU", &info, &ctx), "\"\u{e9}\"");
}

#[test]
fn header_style_keeps_its_escapes_with_the_e_flag() {
    let rule = TestCtx::get("/a\"b]c\\d");
    assert_eq!(render("%{+E}HU", &rule), "/a\\\"b\\]c\\\\d");
}

// ---------------------------------------------------------------- JSON and CBOR

#[test]
fn json_global_object_names_the_items() {
    let ctx = ctx();
    assert_eq!(
        log("%{+json}o%(method)HM %(uri)HU %(status)ST", &http(), &ctx),
        "{\"method\": \"GET\", \"uri\": \"/index.html\", \"status\": 200}"
    );
}

#[test]
fn json_null_for_missing_and_empty_string_for_present_empty() {
    let ctx = ctx();
    assert_eq!(
        log("%{+json}o%(q)HQ %(x)CC", &http(), &ctx),
        "{\"q\": \"\", \"x\": null}"
    );
}

#[test]
fn json_type_casts_on_named_items() {
    let ctx = ctx();
    assert_eq!(
        log("%{+json}o%(a:str)ST %(b:bool)ST %(c:sint)ST", &http(), &ctx),
        "{\"a\": \"200\", \"b\": true, \"c\": 200}"
    );
}

#[test]
fn json_global_skips_literal_text_and_anonymous_items() {
    let ctx = ctx();
    assert_eq!(
        log("%{+json}o hello %HM %(m)HM", &http(), &ctx),
        "{\"m\": \"GET\"}"
    );
    assert_eq!(log("%{+json}o%HM", &http(), &ctx), "{}");
}

#[test]
fn json_lists_and_headers() {
    let ctx = ctx();
    assert_eq!(
        log("%{+json}o%(h)hrl %(h2)hr %(h3)hsl", &http(), &ctx),
        "{\"h\": [\"1wt.eu\"], \"h2\": \"{1wt.eu}\", \"h3\": [\"-\"]}"
    );
}

#[test]
fn json_per_item_has_no_key() {
    let ctx = ctx();
    assert_eq!(
        log("%{+json}HU %{+json}ci %{+json}ST %{+json}cp", &http(), &ctx),
        "\"/index.html\" \"10.0.1.2\" 200 33317"
    );
    assert_eq!(
        log("%{+json}trg %{+json}ts", &http(), &ctx),
        "\"06/Feb/2009:12:14:14 +0000\" \"--\""
    );
    assert_eq!(log("%{+json}HM", &Info::empty(), &ctx), "null");
}

#[test]
fn cbor_global_map_in_hex_and_raw_form() {
    let ctx = ctx();
    assert_eq!(
        log("%{+cbor}o%(m)HM", &http(), &ctx),
        "BF616D7F63474554FFFF"
    );
    assert_eq!(log("%{+cbor}o%(s)ST", &http(), &ctx), "BF617318C8FF");
    assert_eq!(log("%{+cbor}o%(b:bool)ST", &http(), &ctx), "BF6162F5FF");
    assert_eq!(log("%{+cbor}o%(x)CC", &http(), &ctx), "BF6178F6FF");
    assert_eq!(log("%{+cbor}o hello", &http(), &ctx), "BFFF");
    let raw = log_bytes("%{+cbor,+bin}o%(m)HM", &http(), &ctx);
    assert_eq!(
        raw,
        [0xBF, 0x61, b'm', 0x7F, 0x63, b'G', b'E', b'T', 0xFF, 0xFF]
    );
}

/// A header value cannot carry raw bytes: a CR or LF in a binary item would split the header
/// line. In header style the binary CBOR output is hex, as the text CBOR output is.
#[test]
fn binary_cbor_in_a_rule_field_never_writes_a_control_byte() {
    let mut ctx = TestCtx::get("/a");
    ctx.headers.push((b"x".to_vec(), b"a\r\nX-Evil: 1".to_vec()));
    let header_bytes = |text: &str| {
        let fmt = LogFmt::compile(text, &AclSet::new(), true).unwrap_or_else(|e| panic!("{text}: {e}"));
        let mut out = Vec::new();
        fmt.render(&ctx, &RuleInfo(&ctx), &mut Scratch::default(), &mut out);
        out
    };
    let raw = header_bytes("%{+cbor,+bin}o%(v)[req.hdr(x)]");
    assert!(raw.iter().all(|&b| (0x20..0x7f).contains(&b) || b >= 0x80), "{raw:?}");
    assert_eq!(raw, header_bytes("%{+cbor}o%(v)[req.hdr(x)]"));
}

// ---------------------------------------------------------------- compile errors

#[test]
fn named_items_compile_and_bad_names_fail() {
    assert!(LogFmt::compile("%(method)HM", &AclSet::new(), false).is_ok());
    assert!(LogFmt::compile("%(name:str)HM", &AclSet::new(), false).is_ok());
    let (offset, msg) = compile_err("ab %(bad name)HM");
    assert_eq!(offset, 3);
    assert!(msg.contains("invalid character"), "{msg}");
    let (_, msg) = compile_err("%(n:xx)HM");
    assert!(msg.contains("unexpected output type 'xx'"), "{msg}");
    let (_, msg) = compile_err("%(n HM");
    assert!(msg.contains("')'"), "{msg}");
    let (_, msg) = compile_err("%(n)");
    assert!(msg.contains("truncated"), "{msg}");
}

#[test]
fn every_alias_of_the_table_compiles() {
    let names = [
        "o", "OG", "B", "CC", "CS", "H", "ID", "ST", "T", "Ta", "Tc", "Th", "Ti", "Tl", "Tq", "Tr",
        "TR", "Td", "Ts", "Tt", "Tu", "Tw", "U", "ac", "b", "bc", "bi", "bp", "bq", "ci", "cp",
        "f", "fc", "fi", "fp", "ft", "hr", "hrl", "hs", "hsl", "HM", "HP", "HPO", "HQ", "HU", "HV",
        "lc", "ms", "pid", "r", "rc", "rt", "s", "sc", "si", "sp", "sq", "sslc", "sslv", "t", "tr",
        "trg", "trl", "ts", "tsc",
    ];
    for name in names {
        LogFmt::compile(&format!("%{name}"), &AclSet::new(), false)
            .unwrap_or_else(|e| panic!("%{name}: {e}"));
    }
}

#[test]
fn every_alias_renders_something_for_the_http_example() {
    let names = [
        "CC", "CS", "H", "ID", "ST", "T", "Ta", "Tc", "Th", "Ti", "Tl", "Tq", "Tr", "TR", "Td",
        "Ts", "Tt", "Tu", "Tw", "U", "ac", "b", "bc", "bi", "bp", "bq", "ci", "cp", "f", "fc",
        "fi", "fp", "ft", "hr", "hrl", "hs", "hsl", "HM", "HP", "HPO", "HU", "HV", "lc", "ms",
        "pid", "r", "rc", "rt", "s", "sc", "si", "sp", "sq", "sslc", "sslv", "t", "tr", "trg",
        "trl", "ts", "tsc", "B", "OG",
    ];
    let ctx = ctx();
    for name in names {
        let text = log(&format!("%{name}"), &http(), &ctx);
        assert!(!text.is_empty(), "%{name} rendered nothing");
    }
}

/// Bytes that are sent as they are keep their lines, and what the format asks to be escaped is.
#[test]
fn raw_text_escapes_only_what_the_format_asks_for() {
    let raw = |fmt: &str, ctx: &TestCtx| {
        let mut out = Vec::new();
        LogFmt::compile(fmt, &AclSet::new(), false).unwrap().render_raw(ctx, &RuleInfo(ctx), &mut Scratch::default(), &mut out);
        String::from_utf8(out).unwrap()
    };
    let ctx = TestCtx::get("/a").header("X-Q", "a\"b\\c]\r\n\td");
    assert_eq!(raw("1\n2 %[req.hdr(x-q)]", &ctx), "1\n2 a\"b\\c]\r\n\td");
    assert_eq!(raw("%{+Q}[req.hdr(x-q)]", &ctx), "\"a\\\"b\\\\c]\r\n\td\"");
    assert_eq!(raw("%{+E}[req.hdr(x-q)]", &ctx), "a\\\"b\\\\c\\]\r\n\td");
}
