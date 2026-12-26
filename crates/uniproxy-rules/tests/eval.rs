//! Rule evaluation: ordering, final actions, immediate effect of edits, replies and redirects.

use crate::common;

use std::time::Duration;

use common::*;
use uniproxy_acl::sample::Sample;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::{ErrorPage, Phase, Verdict};

fn header_values(list: Option<&[(Vec<u8>, Vec<u8>)]>) -> Vec<(String, String)> {
    list.unwrap_or(&[])
        .iter()
        .map(|(n, v)| {
            (
                String::from_utf8_lossy(n).into_owned(),
                String::from_utf8_lossy(v).into_owned(),
            )
        })
        .collect()
}

fn reply(v: &Verdict) -> &uniproxy_rules::Reply {
    match v {
        Verdict::Respond(r) => r,
        other => panic!("expected a reply, not {other:?}"),
    }
}

// --- Ordering and final actions ---------------------------------------------------------------

#[test]
fn no_rules_means_continue() {
    let rs = parse(Phase::Request, &[]).expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(v, Verdict::Continue);
    assert!(edits.request_headers().is_none());
}

#[test]
fn allow_stops_evaluation_of_the_remaining_rules() {
    let rs = parse(Phase::Request, &["allow", "deny", "set-header X-After yes"]).expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(v, Verdict::Continue);
    assert!(
        edits.request_headers().is_none(),
        "rules after allow must not run"
    );
}

#[test]
fn a_connection_that_is_broken_off_gets_no_other_rule() {
    for (rule, verdict) in [
        ("reject", Verdict::Reject),
        ("reject no-warn", Verdict::Reject),
        ("silent-drop", Verdict::Vanish { hops: None }),
        ("silent-drop rst-ttl 3 no-warn", Verdict::Vanish { hops: Some(3) }),
    ] {
        let rs = parse(Phase::Request, &[rule, "set-header X-After yes"]).expect("parses");
        let (v, edits) = run(&rs, &request());
        assert_eq!(v, verdict, "{rule}");
        assert!(edits.request_headers().is_none(), "{rule}");
    }
    let rs = parse(Phase::Response, &["silent-drop"]).expect("parses");
    assert_eq!(run(&rs, &request()).0, Verdict::Vanish { hops: None });
}

#[test]
fn the_address_of_the_client_moves_for_the_rules_that_follow() {
    let rs = parse(Phase::Request, &["set-src str(203.0.113.9)", "set-src-port int(7)", "set-header X-Who %[src]:%[src_port]"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert!(header_values(edits.request_headers()).contains(&("X-Who".into(), "203.0.113.9:7".into())));
}

#[test]
fn first_matching_final_rule_wins() {
    let rs = parse(
        Phase::Request,
        &["deny status 401 if { path /x }", "deny status 403"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(respond_status(&v), 403);
    let rs = parse(
        Phase::Request,
        &["deny status 401 if { path /a/b }", "deny status 403"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(respond_status(&v), 401);
}

#[test]
fn unless_inverts_the_condition() {
    let rs = parse(Phase::Request, &["deny unless { path /a/b }"]).expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(v, Verdict::Continue);
    let (v, _) = run(&rs, &TestCtx::get("/other"));
    assert_eq!(respond_status(&v), 403);
}

#[test]
fn non_final_actions_are_recorded_before_a_later_deny() {
    let rs = parse(Phase::Request, &["set-header X-A 1", "deny"]).expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(respond_status(&v), 403);
    assert!(header_values(edits.request_headers()).contains(&("X-A".into(), "1".into())));
}

// --- Later rules see earlier edits ------------------------------------------------------------

#[test]
fn condition_sees_a_header_set_by_an_earlier_rule() {
    let rs = parse(
        Phase::Request,
        &[
            "set-header X-Mark yes",
            "deny if { req.hdr(x-mark) -m str yes }",
        ],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(respond_status(&v), 403);
}

#[test]
fn condition_sees_a_header_removed_by_an_earlier_rule() {
    let ctx = request().header("X-Old", "1");
    let rs = parse(
        Phase::Request,
        &["del-header X-Old", "deny if { hdr_cnt(x-old) -m int 0 }"],
    )
    .expect("parses");
    let (v, edits) = run(&rs, &ctx);
    assert_eq!(respond_status(&v), 403);
    assert!(
        header_values(edits.request_headers())
            .iter()
            .all(|(n, _)| n != "X-Old")
    );
    let rs = parse(Phase::Request, &["deny if { hdr_cnt(x-old) -m int 0 }"]).expect("parses");
    let (v, _) = run(&rs, &ctx);
    assert_eq!(v, Verdict::Continue);
}

#[test]
fn condition_sees_a_path_rewritten_by_an_earlier_rule() {
    let rs = parse(
        Phase::Request,
        &["set-path /api%[path]", "deny if { path_beg /api/a }"],
    )
    .expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(respond_status(&v), 403);
    assert_eq!(edits.uri(), Some(&b"/api/a/b?x=1"[..]));
}

#[test]
fn set_path_keeps_the_query_and_set_query_edits_it() {
    let rs = parse(Phase::Request, &["set-path /p", "set-query k=v"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(edits.uri(), Some(&b"/p?k=v"[..]));
}

#[test]
fn set_query_with_empty_value_keeps_the_question_mark() {
    let rs = parse(Phase::Request, &["set-query ''"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(edits.uri(), Some(&b"/a/b?"[..]));
    let rs = parse(Phase::Request, &["set-query ''"]).expect("parses");
    let (_, edits) = run(&rs, &TestCtx::get("/a"));
    assert_eq!(edits.uri(), Some(&b"/a"[..]));
}

#[test]
fn set_pathq_removes_the_query_when_empty_path_is_given() {
    let rs = parse(Phase::Request, &["set-pathq /only"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(edits.uri(), Some(&b"/only"[..]));
}

#[test]
fn set_uri_and_set_method_are_visible_to_later_conditions() {
    let rs = parse(
        Phase::Request,
        &[
            "set-uri http://h.example/z?q=1",
            "set-method POST",
            "deny if { method -m str POST } { url_beg http://h.example/z }",
        ],
    )
    .expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(respond_status(&v), 403);
    assert_eq!(edits.uri(), Some(&b"http://h.example/z?q=1"[..]));
    assert_eq!(edits.method(), Some(&b"POST"[..]));
}

#[test]
fn set_var_is_visible_to_later_conditions() {
    let rs = parse(
        Phase::Request,
        &[
            "set-var(txn.mark) str(yes)",
            "deny if { var(txn.mark) -m str yes }",
        ],
    )
    .expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(respond_status(&v), 403);
    assert_eq!(
        edits
            .var("txn.mark")
            .and_then(|s| s.as_bytes().map(<[u8]>::to_vec)),
        Some(b"yes".to_vec())
    );
}

#[test]
fn unset_var_removes_the_variable_for_later_rules() {
    let rs = parse(
        Phase::Request,
        &[
            "set-var(txn.x) str(a)",
            "unset-var(txn.x)",
            "deny if { var(txn.x) -m found }",
        ],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(v, Verdict::Continue);
}

#[test]
fn set_var_conditions_are_honoured() {
    let ctx = request().header("X-Empty", "");
    let rs = parse(
        Phase::Request,
        &[
            "set-var(txn.a,ifnotempty) req.hdr(x-empty)",
            "set-var(txn.b,ifempty) req.hdr(x-empty)",
            "set-var(txn.c) req.hdr(x-missing)",
        ],
    )
    .expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert!(
        edits.var("txn.a").is_none(),
        "ifnotempty on an empty value does not set"
    );
    assert!(
        edits.var("txn.b").is_some(),
        "ifempty on an empty value sets"
    );
    assert!(
        edits.var("txn.c").is_none(),
        "a missing sample does not set"
    );
}

#[test]
fn set_var_fmt_renders_the_log_format() {
    let rs = parse(Phase::Request, &["set-var-fmt(txn.p) %[path]-%[query]"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(
        edits
            .var("txn.p")
            .and_then(|s| s.as_bytes().map(<[u8]>::to_vec)),
        Some(b"/a/b-x=1".to_vec())
    );
}

#[test]
fn set_log_level_last_one_wins() {
    let rs = parse(
        Phase::Request,
        &["set-log-level info", "set-log-level silent"],
    )
    .expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(v, Verdict::Continue);
    assert_eq!(edits.log_level().map(|l| l.name()), Some("silent"));
}

#[test]
fn capture_stores_at_most_len_bytes() {
    let ctx = request().header("X-C", "abcdef");
    // Slots 0 and 1 are declared, with room for 9 and for 2.
    let mut lens = vec![9, 2];
    let rules = ["capture req.hdr(x-c) len 3", "capture req.hdr(x-c) id 1", "capture req.hdr(x-none) len 7", "capture req.hdr(x-c) len 4"];
    let rs = parse(Phase::Request, &rules).expect("parses").bind_captures(&mut lens);
    assert_eq!(lens, [9, 2, 3, 7, 4]);
    let (_, edits) = run(&rs, &ctx);
    let of_request = |slot, value: &[u8]| (false, slot, value.to_vec());
    assert_eq!(edits.captures(), [of_request(2, b"abc"), of_request(1, b"ab"), of_request(4, b"abcd")]);
    assert!(parse(Phase::Request, &["capture path len 0"]).is_err());
}

// --- Header operations ------------------------------------------------------------------------

#[test]
fn set_header_replaces_all_case_insensitive_occurrences_and_appends() {
    let ctx = request()
        .header("x-out", "old")
        .header("Other", "o")
        .header("X-OUT", "older");
    let rs = parse(Phase::Request, &["set-header X-Out new-%[path]"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(
        header_values(edits.request_headers()),
        vec![
            ("Host".into(), "example.com".into()),
            ("User-Agent".into(), "t/1".into()),
            ("Other".into(), "o".into()),
            ("X-Out".into(), "new-/a/b".into()),
        ]
    );
}

#[test]
fn set_header_value_is_computed_before_removal() {
    let ctx = request().header("X-Chain", "a");
    let rs = parse(Phase::Request, &["set-header X-Chain %[req.hdr(x-chain)]b"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(
        header_values(edits.request_headers()).last(),
        Some(&("X-Chain".into(), "ab".into()))
    );
}

#[test]
fn add_header_keeps_existing_values() {
    let ctx = request().header("X-Add", "1");
    let rs = parse(Phase::Request, &["add-header X-Add 2"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    let names: Vec<_> = header_values(edits.request_headers())
        .into_iter()
        .filter(|(n, _)| n == "X-Add")
        .collect();
    assert_eq!(
        names,
        vec![("X-Add".into(), "1".into()), ("X-Add".into(), "2".into())]
    );
}

#[test]
fn del_header_matching_methods() {
    let ctx = request()
        .header("X-Debug-A", "1")
        .header("X-Debug-B", "2")
        .header("X-Keep", "3");
    let rs = parse(Phase::Request, &["del-header X-Debug -m beg"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    let names: Vec<String> = header_values(edits.request_headers())
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(names, vec!["Host", "User-Agent", "X-Keep"]);

    let rs = parse(Phase::Request, &["del-header x-keep"]).expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert!(
        header_values(edits.request_headers())
            .iter()
            .all(|(n, _)| !n.eq_ignore_ascii_case("x-keep"))
    );
}

#[test]
fn set_header_in_response_phase_edits_response_headers_only() {
    let mut ctx = request();
    ctx.status = Some(200);
    ctx.res_headers
        .push((b"Server".to_vec(), b"secret".to_vec()));
    let rs = parse(
        Phase::Response,
        &["del-header Server", "set-header X-Frame deny"],
    )
    .expect("parses");
    let (v, edits) = run(&rs, &ctx);
    assert_eq!(v, Verdict::Continue);
    assert!(edits.request_headers().is_none());
    assert_eq!(
        header_values(edits.response_headers()),
        vec![("X-Frame".into(), "deny".into())]
    );
}

#[test]
fn after_response_rules_edit_response_headers() {
    let mut ctx = request();
    ctx.res_headers
        .push((b"Cache-Control".to_vec(), b"public".to_vec()));
    let rs = parse(
        Phase::AfterResponse,
        &["replace-value Cache-Control ^public$ private"],
    )
    .expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(
        header_values(edits.response_headers()),
        vec![("Cache-Control".into(), "private".into())]
    );
}

#[test]
fn set_status_and_reason_in_response_are_visible_to_later_conditions() {
    let mut ctx = request();
    ctx.status = Some(200);
    let rs = parse(
        Phase::Response,
        &[
            "set-status 503 reason \"Slow Down\"",
            "deny if { status 503 }",
        ],
    )
    .expect("parses");
    let (v, edits) = run(&rs, &ctx);
    assert_eq!(respond_status(&v), 502);
    assert_eq!(edits.status(), Some(503));
    assert_eq!(edits.reason(), Some("Slow Down"));
}

// --- Rewriting with regular expressions -------------------------------------------------------

#[test]
fn replace_header_uses_backreferences_and_replaces_whole_value() {
    let ctx = request().header(
        "Cookie",
        "foo=foobar; expires=Tue, 14-Jun-2016 01:40:45 GMT;",
    );
    let rs = parse(
        Phase::Request,
        &["replace-header Cookie foo=([^;]*);(.*) foo=\\1;ip=10.0.0.1;\\2"],
    )
    .expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(
        header_values(edits.request_headers())
            .iter()
            .find(|(n, _)| n == "Cookie")
            .map(|(_, v)| v.clone()),
        Some("foo=foobar;ip=10.0.0.1; expires=Tue, 14-Jun-2016 01:40:45 GMT;".to_owned())
    );
}

#[test]
fn replace_value_works_on_each_comma_separated_value_and_keeps_separators() {
    let ctx = request().header("X-Forwarded-For", "192.168.10.1, 192.168.13.24, 10.0.0.37");
    let rs = parse(
        Phase::Request,
        &["replace-value X-Forwarded-For ^192\\.168\\.(.*)$ 172.16.\\1"],
    )
    .expect("parses");
    let (_, edits) = run(&rs, &ctx);
    assert_eq!(
        header_values(edits.request_headers())
            .iter()
            .find(|(n, _)| n == "X-Forwarded-For")
            .map(|(_, v)| v.clone()),
        Some("172.16.10.1, 172.16.13.24, 10.0.0.37".to_owned())
    );
}

#[test]
fn replace_header_without_match_changes_nothing() {
    let rs = parse(
        Phase::Request,
        &["replace-header User-Agent '^curl (.*)' x"],
    )
    .expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(
        header_values(edits.request_headers()).last(),
        Some(&("User-Agent".into(), "t/1".into()))
    );
}

#[test]
fn replace_path_prefixes_and_strips() {
    let rs = parse(Phase::Request, &["replace-path (.*) /foo\\1"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(edits.uri(), Some(&b"/foo/a/b?x=1"[..]));

    let rs = parse(Phase::Request, &["replace-path /foo/(.*) /\\1"]).expect("parses");
    let (_, edits) = run(&rs, &TestCtx::get("/foo/bar?q=1"));
    assert_eq!(edits.uri(), Some(&b"/bar?q=1"[..]));
}

#[test]
fn replace_path_only_touches_the_path() {
    let rs = parse(Phase::Request, &["replace-path /a /z"]).expect("parses");
    let (_, edits) = run(&rs, &TestCtx::get("/q?a=1"));
    assert_eq!(
        edits.uri(),
        None,
        "the regex does not match the path, so nothing changes"
    );
}

#[test]
fn replace_pathq_and_replace_uri() {
    let rs = parse(Phase::Request, &["replace-pathq ^/a/b\\?x=1$ /new?y=2"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(edits.uri(), Some(&b"/new?y=2"[..]));

    let rs = parse(Phase::Request, &["replace-uri ^/a/(.*)$ http://h/\\1"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(edits.uri(), Some(&b"http://h/b?x=1"[..]));
}

// --- Replies ----------------------------------------------------------------------------------

#[test]
fn deny_defaults_to_403_in_requests_and_502_in_responses() {
    let rs = parse(Phase::Request, &["deny"]).expect("parses");
    let (v, _) = run(&rs, &request());
    let r = reply(&v);
    assert_eq!(r.status, 403);
    assert_eq!(r.error_page, Some(ErrorPage::Default));
    assert!(r.body.is_empty());

    let mut ctx = request();
    ctx.status = Some(200);
    let rs = parse(Phase::Response, &["deny"]).expect("parses");
    let (v, _) = run(&rs, &ctx);
    assert_eq!(reply(&v).status, 502);
}

#[test]
fn deny_status_is_an_alias_of_status_with_default_errorfiles() {
    let rs = parse(Phase::Request, &["deny deny_status 404"]).expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).status, 404);
    assert_eq!(reply(&v).error_page, Some(ErrorPage::Default));
}

#[test]
fn deny_with_errorfile_and_named_errorfiles() {
    let rs = parse(
        Phase::Request,
        &["deny status 429 errorfile /etc/err/429.http"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(
        reply(&v).error_page,
        Some(ErrorPage::File("/etc/err/429.http".into()))
    );
    let rs = parse(Phase::Request, &["deny status 429 errorfiles mine"]).expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).error_page, Some(ErrorPage::Named("mine".into())));
}

#[test]
fn return_without_payload_is_an_empty_200() {
    let rs = parse(Phase::Request, &["return"]).expect("parses");
    let (v, _) = run(&rs, &request());
    let r = reply(&v);
    assert_eq!(r.status, 200);
    assert_eq!(r.reason, "OK");
    assert!(r.body.is_empty());
    assert!(r.headers.is_empty());
    assert_eq!(r.error_page, None);
}

#[test]
fn return_string_with_content_type_and_hdr_arguments() {
    let rs = parse(
        Phase::Request,
        &["return status 403 content-type text/plain string denied hdr X-Why blocked hdr X-Path %[path]"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    let r = reply(&v);
    assert_eq!(r.status, 403);
    assert_eq!(r.reason, "Forbidden");
    assert_eq!(r.body, b"denied");
    assert_eq!(
        r.headers,
        vec![
            (b"Content-Type".to_vec(), b"text/plain".to_vec()),
            (b"X-Why".to_vec(), b"blocked".to_vec()),
            (b"X-Path".to_vec(), b"/a/b".to_vec()),
        ]
    );
}

#[test]
fn return_lf_string_is_rendered() {
    let rs = parse(
        Phase::Request,
        &["return status 403 content-type text/plain lf-string \"Access denied. IP %[src] is blocked.\""],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).body, b"Access denied. IP 192.0.2.1 is blocked.");
}

#[test]
fn return_file_is_read_at_parse_time() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("uniproxy-rules-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("payload.txt");
    std::fs::write(&path, b"from file").expect("write");
    let line = format!("return content-type text/plain file {}", path.display());
    let rs = parse(Phase::Request, &[line.as_str()]).expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).body, b"from file");
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn return_file_and_lf_file_refuse_non_regular_files() {
    let err = parse(Phase::Request, &["return content-type text/plain file /dev/null"]).unwrap_err();
    assert!(err[0].message.contains("regular file"), "{err:?}");
    let err = parse(Phase::Request, &["return content-type text/plain lf-file /dev/null"]).unwrap_err();
    assert!(err[0].message.contains("regular file"), "{err:?}");
}

#[test]
fn return_file_is_refused_when_file_reads_are_disabled() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("uniproxy-rules-no-file-reads-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("payload.txt");
    std::fs::write(&path, b"secret").expect("write");
    let restricted = uniproxy_acl::cond::AclSet::new().without_file_reads();
    let line_raw = format!("return content-type text/plain file {}", path.display());
    let line_lf = format!("return content-type text/plain lf-file {}", path.display());
    let pos = uniproxy_rules::Pos { file: "test".to_string(), line: 1 };
    assert!(uniproxy_rules::RuleSet::parse(&[(line_raw.as_str(), pos.clone())], &restricted, Phase::Request).is_err());
    assert!(uniproxy_rules::RuleSet::parse(&[(line_lf.as_str(), pos)], &restricted, Phase::Request).is_err());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn tarpit_responds_with_a_delay_and_500_by_default() {
    let rs = parse(Phase::Request, &["tarpit"]).expect("parses");
    let (v, _) = run(&rs, &request());
    let r = reply(&v);
    assert_eq!(r.status, 500);
    assert_eq!(r.delay, Some(Duration::from_secs(5)));
    assert_eq!(r.error_page, Some(ErrorPage::Default));

    let rs = parse(Phase::Request, &["tarpit deny_status 429"]).expect("parses");
    let rs = rs.with_tarpit_delay(Duration::from_millis(250));
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).status, 429);
    assert_eq!(reply(&v).delay, Some(Duration::from_millis(250)));
}

#[test]
fn auth_challenges_with_basic_realm() {
    let rs = parse(Phase::Request, &["auth realm \"admin area\""]).expect("parses");
    let (v, _) = run(&rs, &request());
    let r = reply(&v);
    assert_eq!(r.status, 401);
    assert_eq!(r.reason, "Unauthorized");
    assert_eq!(
        r.headers,
        vec![(
            b"WWW-Authenticate".to_vec(),
            b"Basic realm=\"admin area\"".to_vec()
        )]
    );
}

#[test]
fn auth_without_realm_and_with_quotes_in_realm() {
    let rs = parse(Phase::Request, &["auth"]).expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(
        reply(&v).headers,
        vec![(b"WWW-Authenticate".to_vec(), b"Basic realm=\"\"".to_vec())]
    );

    let rs = parse(Phase::Request, &["auth realm 'a\"b\\c'"]).expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(
        reply(&v).headers,
        vec![(
            b"WWW-Authenticate".to_vec(),
            b"Basic realm=\"a\\\"b\\\\c\"".to_vec()
        )]
    );
}

#[test]
fn auth_rule_with_authorized_condition_is_skipped() {
    let ctx = request().header("Authorization", "Basic YWRtaW46c2VjcmV0");
    let rs = parse(
        Phase::Request,
        &["auth unless { req.hdr(authorization) -m found }", "allow"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &ctx);
    assert_eq!(v, Verdict::Continue);
}

// --- Redirects --------------------------------------------------------------------------------

#[test]
fn redirect_scheme_builds_https_url_from_host_and_uri() {
    let rs = parse(Phase::Request, &["redirect scheme https"]).expect("parses");
    let (v, _) = run(&rs, &request());
    let r = reply(&v);
    assert_eq!(r.status, 302);
    assert_eq!(r.reason, "Found");
    assert_eq!(
        r.headers,
        vec![(
            b"Location".to_vec(),
            b"https://example.com/a/b?x=1".to_vec()
        )]
    );
    assert!(r.body.is_empty());
}

#[test]
fn redirect_scheme_code_drop_query_and_append_slash() {
    let rs = parse(
        Phase::Request,
        &["redirect scheme https code 301 drop-query"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).status, 301);
    assert_eq!(reply(&v).headers[0].1, b"https://example.com/a/b");

    let rs = parse(
        Phase::Request,
        &["redirect scheme https code 301 drop-query append-slash"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).headers[0].1, b"https://example.com/a/b/");

    let rs = parse(
        Phase::Request,
        &["redirect scheme https drop-query append-slash"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &TestCtx::get("/a/?x=1").header("Host", "example.com"));
    assert_eq!(reply(&v).headers[0].1, b"https://example.com/a/");
}

#[test]
fn redirect_scheme_without_host_is_refused_and_no_path_means_slash() {
    let rs = parse(Phase::Request, &["redirect scheme https"]).expect("parses");
    let (v, _) = run(&rs, &TestCtx::get("/a"));
    assert_eq!(respond_status(&v), 400);

    let rs = parse(Phase::Request, &["redirect scheme https"]).expect("parses");
    let (v, _) = run(&rs, &TestCtx::get("*").header("Host", "h"));
    assert_eq!(reply(&v).headers[0].1, b"https://h/");
}

#[test]
fn redirect_prefix_inserts_before_the_uri_unless_the_prefix_is_slash() {
    let rs = parse(Phase::Request, &["redirect prefix https://new.example"]).expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).headers[0].1, b"https://new.example/a/b?x=1");

    let rs = parse(Phase::Request, &["redirect prefix /"]).expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).headers[0].1, b"/a/b?x=1");

    let rs = parse(
        Phase::Request,
        &["redirect prefix https://new.example drop-query"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).headers[0].1, b"https://new.example/a/b");
}

#[test]
fn redirect_location_formats_and_keep_query() {
    let rs = parse(
        Phase::Request,
        &["redirect location /login?next=%[path] code 307"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).status, 307);
    assert_eq!(reply(&v).headers[0].1, b"/login?next=/a/b");

    let rs = parse(Phase::Request, &["redirect location https://h/ keep-query"]).expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).headers[0].1, b"https://h/?x=1");

    let rs = parse(
        Phase::Request,
        &["redirect location https://h/?a=0 keep-query"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(reply(&v).headers[0].1, b"https://h/?a=0&x=1");
}

#[test]
fn redirect_cookie_options_add_set_cookie_headers() {
    let rs = parse(
        Phase::Request,
        &["redirect location / set-cookie SEEN=1 clear-cookie USERID= clear-cookie OLD set-cookie-fmt ID=%[src_port]"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(
        reply(&v).headers,
        vec![
            (b"Location".to_vec(), b"/".to_vec()),
            (b"Set-Cookie".to_vec(), b"SEEN=1".to_vec()),
            (b"Set-Cookie".to_vec(), b"USERID=; Max-Age=0".to_vec()),
            (b"Set-Cookie".to_vec(), b"OLD; Max-Age=0".to_vec()),
            (b"Set-Cookie".to_vec(), b"ID=40000".to_vec()),
        ]
    );
}

#[test]
fn redirect_ignore_empty_skips_the_rule_when_the_target_is_empty() {
    let rs = parse(
        Phase::Request,
        &[
            "redirect location %[req.hdr(x-target)] ignore-empty",
            "deny",
        ],
    )
    .expect("parses");
    let (v, _) = run(&rs, &request());
    assert_eq!(
        respond_status(&v),
        403,
        "the redirect is skipped, the deny applies"
    );

    let ctx = request().header("X-Target", "/ok");
    let (v, _) = run(&rs, &ctx);
    assert_eq!(reply(&v).status, 302);
}

#[test]
fn redirect_in_response_phase_is_a_reply() {
    let mut ctx = request();
    ctx.status = Some(200);
    let rs = parse(Phase::Response, &["redirect location /moved code 301"]).expect("parses");
    let (v, _) = run(&rs, &ctx);
    assert_eq!(reply(&v).status, 301);
    assert_eq!(reply(&v).headers[0].1, b"/moved");
}

// --- Header injection through log-format -----------------------------------------------------

#[test]
fn header_injection_through_a_sample_is_neutralised() {
    let ctx = request().header("X-Evil", "a\r\nSet-Cookie: pwned=1\r\n\0end");
    let rs = parse(
        Phase::Request,
        &[
            "set-header X-Out %[req.hdr(x-evil)]",
            "return status 403 hdr X-Echo %[req.hdr(x-evil)]",
        ],
    )
    .expect("parses");
    let (v, edits) = run(&rs, &ctx);
    let out = header_values(edits.request_headers());
    let value = &out.iter().find(|(n, _)| n == "X-Out").expect("set").1;
    assert!(!value.contains('\r') && !value.contains('\n') && !value.contains('\0'));
    assert_eq!(value, "a%0D%0ASet-Cookie: pwned=1%0D%0A%00end");
    let r = reply(&v);
    for (_, v) in &r.headers {
        assert!(!v.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0));
    }
    assert_eq!(
        r.headers,
        vec![(
            b"X-Echo".to_vec(),
            b"a%0D%0ASet-Cookie: pwned=1%0D%0A%00end".to_vec()
        )]
    );
}

#[test]
fn header_injection_through_redirect_location_and_cookies_is_neutralised() {
    let ctx = request().header("X-Evil", "x\r\nInjected: 1");
    let rs = parse(
        Phase::Request,
        &["redirect location /p?q=%[req.hdr(x-evil)] set-cookie-fmt C=%[req.hdr(x-evil)]"],
    )
    .expect("parses");
    let (v, _) = run(&rs, &ctx);
    for (n, v) in &reply(&v).headers {
        assert!(!n.iter().chain(v.iter()).any(|&b| b == b'\r' || b == b'\n'));
    }
    assert_eq!(reply(&v).headers[0].1, b"/p?q=x%0D%0AInjected: 1");
    assert_eq!(reply(&v).headers[1].1, b"C=x%0D%0AInjected: 1");
}

#[test]
fn literal_control_characters_in_config_text_are_encoded_too() {
    let rs = parse(Phase::Request, &["set-header X-Lit a\\nb"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert_eq!(
        header_values(edits.request_headers()).last(),
        Some(&("X-Lit".into(), "a%0Ab".into()))
    );
}

// --- Edits are visible through the accessors -------------------------------------------------

#[test]
fn request_headers_are_none_until_a_header_rule_runs() {
    let rs = parse(Phase::Request, &["set-method GET"]).expect("parses");
    let (_, edits) = run(&rs, &request());
    assert!(edits.request_headers().is_none());
    assert_eq!(edits.method(), Some(&b"GET"[..]));
}

/// What a converter stores is seen at once: by the rest of the same condition, by the same
/// expression, by the action, and by the rules after it.
#[test]
fn a_variable_that_a_converter_sets_is_seen_at_once() {
    let ctx = TestCtx::get("/a/b");
    let seen = |rules: &[&str]| {
        let (verdict, edits) = run(&parse(Phase::Request, rules).expect("parses"), &ctx);
        assert_eq!(verdict, Verdict::Continue, "{rules:?}");
        edits.vars().map(|(n, v)| (n.to_owned(), v.cloned())).collect::<Vec<_>>()
    };
    let text = |name: &str, v: &str| (name.to_owned(), Some(Sample::Str(v.as_bytes().to_vec().into())));
    assert_eq!(
        seen(&["set-var(txn.out) var(txn.p) if { path,set-var(txn.p) -m found } { var(txn.p) /a/b }"]),
        [text("txn.p", "/a/b"), text("txn.out", "/a/b")]
    );
    assert_eq!(seen(&["set-var-fmt(txn.out) %[path,set-var(txn.p)]+%[var(txn.p)]"]), [text("txn.out", "/a/b+/a/b"), text("txn.p", "/a/b")]);
    // The action is done last, and `ifnotexists` sees what the converter has just stored.
    assert_eq!(seen(&["set-var(txn.p) path,set-var(txn.p),length"]), [("txn.p".to_owned(), Some(Sample::Int(4)))]);
    assert_eq!(seen(&["set-var(txn.p,ifnotexists) path,set-var(txn.p),length"]), [text("txn.p", "/a/b")]);
    // One that is unset is not there, though it existed.
    assert_eq!(seen(&["set-var(txn.p) path", "set-var(txn.q) var(txn.p) if { path,unset-var(txn.p) -m found }"])[0], ("txn.p".to_owned(), None));
}

#[test]
fn wait_for_handshake_changes_nothing_and_the_rules_after_it_run() {
    let rs = parse(Phase::Request, &["wait-for-handshake", "set-header X-After yes"]).expect("parses");
    let (v, edits) = run(&rs, &request());
    assert_eq!(v, Verdict::Continue);
    assert_eq!(header_values(edits.request_headers()).last(), Some(&("X-After".to_string(), "yes".to_string())));
}

#[test]
fn a_body_and_a_variable_keep_the_lines_of_their_format() {
    let ctx = request().header("X-Text", "x\r\ny");
    for rule in [
        r#"return content-type text/plain lf-string "a\nb\r\n%[req.hdr(x-text)]""#,
        r#"deny content-type text/plain lf-string "a\nb\r\n%[req.hdr(x-text)]""#,
    ] {
        let (v, _) = run(&parse(Phase::Request, &[rule]).expect("parses"), &ctx);
        assert_eq!(reply(&v).body, b"a\nb\r\nx\r\ny", "{rule}");
    }
    let rules = [r#"set-var-fmt(txn.v) "a\n%[req.hdr(x-text)]""#, "set-header X-Out %[var(txn.v)]"];
    let (_, edits) = run(&parse(Phase::Request, &rules).expect("parses"), &ctx);
    assert_eq!(edits.var("txn.v").and_then(Sample::as_bytes), Some(&b"a\nx\r\ny"[..]));
    // A field of the message has one line, wherever its value comes from.
    let out = edits.request_headers().unwrap().iter().find(|(n, _)| n == b"X-Out").map(|(_, v)| v.as_slice());
    assert_eq!(out, Some(&b"a%0Ax%0D%0Ay"[..]));
    let (v, _) = run(&parse(Phase::Request, &["return content-type text/plain string ok hdr X-Out %[req.hdr(x-text)]"]).expect("parses"), &ctx);
    assert_eq!(reply(&v).headers.last().unwrap().1, b"x%0D%0Ay");
}

/// As a map is.
#[test]
fn a_reply_file_is_found_in_the_directory_of_the_configuration() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("uniproxy-rules-reply-dir-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("pages")).expect("dir");
    std::fs::write(dir.join("pages/one.txt"), b"one %[path]\n").expect("write");
    let acls = uniproxy_acl::cond::AclSet::new().with_base_dir(&dir);
    let parse = |line: &str| uniproxy_rules::RuleSet::parse(&[(line, uniproxy_rules::Pos { file: "test".into(), line: 1 })], &acls, Phase::Request);
    for (kind, body) in [("file", "one %[path]\n"), ("lf-file", "one /a/b\n")] {
        let rs = parse(&format!("return content-type text/plain {kind} pages/one.txt")).expect(kind);
        assert_eq!(reply(&run(&rs, &request()).0).body, body.as_bytes(), "{kind}");
        // What is not there is still found where the tests run.
        parse(&format!("return content-type text/plain {kind} Cargo.toml")).expect(kind);
        let missing = parse(&format!("return content-type text/plain {kind} pages/none.txt")).expect_err("missing");
        assert!(missing[0].message.contains("cannot read 'pages/none.txt'"), "{missing:?}");
    }
    std::fs::remove_dir_all(&dir).ok();
}
