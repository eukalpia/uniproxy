//! Rule parsing: actions, phases, conditions, error messages and byte positions.

use crate::common;

use common::*;
use uniproxy_rules::matrix::{IMPLEMENTED, MATRIX};
use uniproxy_rules::{NOT_IMPLEMENTED, Phase};

#[test]
fn allow_parses_and_takes_no_arguments() {
    parse_ok(Phase::Request, "allow");
    let e = parse_err(Phase::Request, "allow extra");
    assert_eq!(e.offset, 6);
    assert_eq!(e.message, "'allow' takes no arguments");
}

#[test]
fn unknown_action_is_reported_at_its_position() {
    let e = parse_err(Phase::Request, "frobnicate x");
    assert_eq!(e.offset, 0);
    assert_eq!(e.message, "unknown action 'frobnicate'");
    assert_eq!(e.pos, pos(1));
}

#[test]
fn tcp_only_action_is_not_valid_in_http_rules() {
    let e = parse_err(Phase::Request, "accept");
    assert_eq!(e.message, "'accept' is not valid in http-request rules");
}

#[test]
fn phase_restrictions_follow_the_matrix() {
    assert_eq!(
        parse_err(Phase::Response, "auth").message,
        "'auth' is not valid in http-response rules"
    );
    assert_eq!(
        parse_err(Phase::Response, "set-path /x").message,
        "'set-path' is not valid in http-response rules"
    );
    assert_eq!(
        parse_err(Phase::AfterResponse, "deny").message,
        "'deny' is not valid in http-after-response rules"
    );
    parse_ok(Phase::AfterResponse, "set-header X-A 1");
    parse_ok(Phase::Response, "set-status 503");
    assert_eq!(
        parse_err(Phase::Request, "set-status 503").message,
        "'set-status' is not valid in http-request rules"
    );
}

#[test]
fn unimplemented_http_action_is_a_precise_error_and_is_listed() {
    let e = parse_err(Phase::Request, "set-nice 10");
    assert_eq!(e.offset, 0);
    assert_eq!(e.message, "not implemented yet: set-nice");
    assert!(
        NOT_IMPLEMENTED
            .iter()
            .any(|(a, r)| *a == "set-nice" && !r.is_empty())
    );
}

#[test]
fn every_http_action_of_the_matrix_is_implemented_or_listed_exactly_once() {
    for (kw, [req, res, aft]) in MATRIX {
        let http = *req || *res || *aft;
        let implemented = IMPLEMENTED.contains(kw);
        let listed = NOT_IMPLEMENTED.iter().filter(|(a, _)| a == kw).count();
        if http {
            assert!(
                implemented ^ (listed == 1),
                "{kw}: implemented={implemented}, listed={listed}"
            );
        } else {
            assert!(!implemented && listed == 0, "{kw} is not an HTTP action");
        }
    }
    for (kw, _) in NOT_IMPLEMENTED {
        assert!(
            MATRIX.iter().any(|(m, _)| m == kw),
            "{kw} is not in the matrix"
        );
    }
    for kw in [
        "normalize-uri",
        "set-timeout",
        "set-retries",
        "disable-l7-retry",
        "pause",
        "wait-for-body",
    ] {
        assert!(IMPLEMENTED.contains(&kw), "{kw} is implemented");
    }
}

#[test]
fn condition_positions_are_relative_to_the_line() {
    let e = parse_err(Phase::Request, "allow if nosuch");
    assert_eq!(e.offset, 9);
    assert_eq!(e.message, "no such ACL 'nosuch'");
    let e = parse_err(Phase::Request, "allow if");
    assert_eq!(e.offset, 6);
    assert_eq!(e.message, "missing condition");
}

#[test]
fn if_and_unless_are_both_accepted() {
    parse_ok(Phase::Request, "deny if { path /x }");
    parse_ok(Phase::Request, "deny unless { path /x }");
    parse_ok(
        Phase::Request,
        "deny status 403 unless { path /x } # comment",
    );
}

#[test]
fn comments_and_blank_lines_produce_no_rules() {
    let rs = parse(Phase::Request, &["# nothing", "   ", "", "\t# more"]).expect("parses");
    assert!(rs.is_empty());
}

#[test]
fn errors_from_several_lines_are_all_reported_with_their_positions() {
    let errs = parse(Phase::Request, &["allow", "bogus", "allow if nosuch"]).unwrap_err();
    assert_eq!(errs.len(), 2);
    assert_eq!(errs[0].pos, pos(2));
    assert_eq!(errs[1].pos, pos(3));
}

#[test]
fn set_header_needs_name_and_format() {
    let e = parse_err(Phase::Request, "set-header X");
    assert_eq!(e.offset, 12);
    assert_eq!(e.message, "'set-header' needs a <fmt> argument");
}

#[test]
fn header_names_must_be_tokens() {
    let e = parse_err(Phase::Request, "set-header \"bad name\" x");
    assert_eq!(e.offset, 11);
    assert_eq!(e.message, "invalid header name 'bad name'");
}

#[test]
fn del_header_method_is_checked() {
    let e = parse_err(Phase::Request, "del-header X -m bogus");
    assert_eq!(e.offset, 16);
    assert_eq!(e.message, "unknown matching method 'bogus'");
    parse_ok(Phase::Request, "del-header X -m beg");
    parse_ok(Phase::Response, "del-header X");
}

#[test]
fn replace_header_regex_errors_point_at_the_regex() {
    let e = parse_err(Phase::Request, "replace-header X ( y");
    assert_eq!(e.offset, 17);
    assert!(e.message.starts_with("invalid regex"), "{}", e.message);
}

#[test]
fn replace_header_backreference_must_exist_in_the_regex() {
    let e = parse_err(Phase::Request, "replace-header X (a) \\2");
    assert_eq!(e.offset, 21);
    assert!(e.message.contains("backreference \\2"), "{}", e.message);
    parse_ok(Phase::Request, "replace-header X (a) \\1-\\0");
}

#[test]
fn set_var_checks_name_and_conditions() {
    let e = parse_err(Phase::Request, "set-var(foo) str(x)");
    assert_eq!(e.offset, 0);
    assert_eq!(e.message, "invalid variable name 'foo'");
    let e = parse_err(Phase::Request, "set-var(txn.x,ifbogus) str(a)");
    assert_eq!(e.offset, 0);
    assert_eq!(e.message, "unknown set-var condition 'ifbogus'");
    parse_ok(Phase::Request, "set-var(txn.x,ifnotempty,ifgt) str(a)");
    parse_ok(Phase::Request, "set-var-fmt(txn.x) %[src]:%[src_port]");
    parse_ok(Phase::Request, "unset-var(txn.x)");
}

#[test]
fn set_status_range_and_reason() {
    let e = parse_err(Phase::Response, "set-status 1000");
    assert_eq!(e.offset, 11);
    assert_eq!(e.message, "status code must be between 100 and 999");
    parse_ok(Phase::Response, "set-status 503 reason \"Slow Down\"");
}

#[test]
fn return_status_range_and_string_needs_content_type() {
    let e = parse_err(Phase::Request, "return status 99");
    assert_eq!(e.offset, 14);
    assert_eq!(e.message, "status code must be between 200 and 599");
    let e = parse_err(Phase::Request, "return string hello");
    assert_eq!(e.offset, 7);
    assert_eq!(e.message, "'string' needs a 'content-type'");
    parse_ok(
        Phase::Request,
        "return content-type text/plain string hello",
    );
}

#[test]
fn redirect_code_is_restricted() {
    let e = parse_err(Phase::Request, "redirect location /x code 304");
    assert_eq!(e.offset, 26);
    assert_eq!(
        e.message,
        "redirect code must be one of 301, 302, 303, 307, 308"
    );
}

#[test]
fn redirect_in_responses_is_location_only() {
    let e = parse_err(Phase::Response, "redirect prefix /x");
    assert_eq!(e.offset, 9);
    assert_eq!(
        e.message,
        "only 'redirect location' is allowed in http-response rules"
    );
    parse_ok(Phase::Response, "redirect location /x");
}

#[test]
fn capture_id_names_a_declared_slot() {
    parse_ok(Phase::Request, "capture req.hdr(x) id 0");
    parse_ok(Phase::Response, "capture res.hdr(x) id 3");
    parse_ok(Phase::Request, "capture req.hdr(x) len 16");
    let e = parse_err(Phase::Request, "capture req.hdr(x) id zero");
    assert_eq!(e.message, "capture id must be a number");
    let e = parse_err(Phase::Request, "capture req.hdr(x) id 0 len 4");
    assert!(e.message.contains("capture id") || e.message.contains("unexpected"), "{}", e.message);
}

#[test]
fn log_format_errors_point_into_the_line() {
    let e = parse_err(Phase::Request, "set-header X-A %zz");
    assert_eq!(e.offset, 15);
    assert!(e.message.contains("%zz"), "{}", e.message);
    let e = parse_err(Phase::Request, "set-header X-A %[nosuch]");
    assert_eq!(e.offset, 15);
    assert_eq!(e.message, "unknown sample fetch 'nosuch'");
}

#[test]
fn parse_collects_only_real_rules() {
    let rs = parse(
        Phase::Request,
        &["set-header X-A 1", "# c", "allow if { path /x }"],
    )
    .expect("parses");
    assert_eq!(rs.len(), 2);
    assert_eq!(rs.phase(), Phase::Request);
}

#[test]
fn every_implemented_action_parses_in_its_phases() {
    let cases: &[(Phase, &str)] = &[
        (Phase::Request, "allow"),
        (
            Phase::Request,
            "deny status 403 content-type text/plain string no hdr X-A 1",
        ),
        (
            Phase::Request,
            "return status 200 content-type text/plain lf-string ok",
        ),
        (Phase::Request, "redirect location /x code 301 drop-query"),
        (Phase::Request, "tarpit deny_status 429"),
        (Phase::Request, "auth realm r"),
        (Phase::Request, "set-header X-A 1"),
        (Phase::Request, "add-header X-A 1"),
        (Phase::Request, "del-header X-A -m str"),
        (Phase::Request, "replace-header X-A (a) b"),
        (Phase::Request, "replace-value X-A (a) b"),
        (Phase::Request, "set-path /p"),
        (Phase::Request, "set-pathq /p"),
        (Phase::Request, "set-query a=1"),
        (Phase::Request, "set-uri /u"),
        (Phase::Request, "set-method GET"),
        (Phase::Request, "replace-path (a) b"),
        (Phase::Request, "replace-pathq (a) b"),
        (Phase::Request, "replace-uri (a) b"),
        (Phase::Request, "set-var(txn.x) str(a)"),
        (Phase::Request, "set-var-fmt(txn.x) a"),
        (Phase::Request, "unset-var(txn.x)"),
        (Phase::Request, "set-log-level debug"),
        (Phase::Response, "set-status 503 reason r"),
        (Phase::Request, "capture req.hdr(x) len 8"),
        (Phase::Response, "deny"),
        (Phase::Response, "return status 302"),
        (Phase::Response, "redirect location /x"),
        (Phase::Response, "set-header X-A 1"),
    ];
    for (phase, line) in cases {
        parse_ok(*phase, line);
    }
    assert_eq!(cases.len(), 29);
}

#[test]
fn arity_errors_name_the_missing_argument() {
    let e = parse_err(Phase::Request, "replace-path (a)");
    assert_eq!(e.message, "'replace-path' needs a <fmt> argument");
    let e = parse_err(Phase::Request, "set-method GET extra");
    assert_eq!(e.offset, 15);
    assert_eq!(e.message, "unexpected argument 'extra'");
    let e = parse_err(Phase::Request, "set-log-level loud");
    assert_eq!(e.offset, 14);
    assert_eq!(e.message, "unknown log level 'loud'");
    let e = parse_err(Phase::Response, "set-status 503 reason \"a\\nb\"");
    assert!(e.message.contains("control characters"), "{}", e.message);
}

/// A variable that a rule sets must be in a scope the phase has: before a stream exists only `proc`
/// and `sess` do (vars.c keeps the others in the stream). The check covers the actions and the
/// converters of their expressions and conditions alike.
#[test]
fn converter_writes_follow_the_scope_of_the_phase() {
    let e = parse_err(Phase::TcpRequestConnection, "set-var(txn.x) src");
    assert_eq!(e.message, "variable 'txn.x' cannot be set in tcp-request connection: only proc. and sess. exist before a stream");
    let refused = |phase, line: &str| parse(phase, &[line]).err().map(|errs| errs[0].message.clone());
    let msg = refused(Phase::TcpRequestConnection, "accept if { str(a),set-var(txn.x) -m found }");
    assert_eq!(msg.as_deref(), Some("variable 'txn.x' cannot be set in tcp-request connection: only proc. and sess. exist before a stream"));
    for (phase, line) in [
        (Phase::TcpRequestConnection, "accept if { str(a),set-var(proc.x) -m found }"),
        (Phase::TcpRequestConnection, "set-var(sess.x) src"),
        (Phase::TcpRequestContent, "accept if { str(a),set-var(txn.x) -m found }"),
        (Phase::Request, "set-var(req.x) str(a)"),
        (Phase::Response, "set-header x %[str(a),set-var(res.x)]"),
    ] {
        assert!(parse(phase, &[line]).is_ok(), "{line}: {:?}", parse(phase, &[line]).err());
    }
    assert!(refused(Phase::TcpRequestSession, "accept if { str(a),set-var(req.x) -m found }").is_some());
}

/// A log format is written after the rules, where a variable is no longer read: a write in it is
/// an error at load, not a value that is silently lost.
#[test]
fn a_log_format_cannot_write_a_variable() {
    let acls = uniproxy_acl::cond::AclSet::new();
    let e = uniproxy_rules::LogFmt::compile_log("%[str(a),set-var(txn.x)]", &acls).err().map(|e| e.message);
    assert_eq!(e.as_deref(), Some("set-var and unset-var: only a rule can have this converter"));
}

/// `capture-req` and `capture-res` store into the slots of HTTP transactions only.
#[test]
fn capture_converters_are_for_http_rules() {
    let e = parse_err(Phase::TcpRequestContent, "accept if { str(a),capture-req(0) -m found }");
    assert_eq!(e.message, "capture-req is for HTTP rules, not tcp-request content");
    assert!(parse(Phase::Request, &["set-header x %[str(a),capture-req(0)]"]).is_ok());
}

/// `debug` writes to the log of HTTP transactions: TCP rules have no log line to write to, and a
/// log format is not a rule.
#[test]
fn debug_is_for_http_rules_and_not_for_log_formats() {
    let e = parse_err(Phase::TcpRequestContent, "accept if { str(a),debug(p) -m found }");
    assert_eq!(e.message, "debug is for HTTP rules, not tcp-request content: these have no log line yet");
    assert!(parse(Phase::Request, &["set-header x %[str(a),debug(p)]"]).is_ok());
    let acls = uniproxy_acl::cond::AclSet::new();
    let e = uniproxy_rules::LogFmt::compile_log("%[str(a),debug(p)]", &acls).err().map(|e| e.message);
    assert!(e.is_some_and(|m| m.starts_with("debug: ")));
}

#[test]
fn wait_for_handshake_is_an_http_request_action_without_arguments() {
    parse_ok(Phase::Request, "wait-for-handshake");
    let e = parse_err(Phase::Request, "wait-for-handshake now");
    assert_eq!(e.message, "'wait-for-handshake' takes no arguments");
    let e = parse_err(Phase::Response, "wait-for-handshake");
    assert!(e.message.contains("not valid"), "{}", e.message);
}

/// A rule that refuses what is not allowed cannot be got around, and one that refuses a pattern can.
#[test]
fn rules_that_another_form_of_the_request_gets_around_are_known() {
    let acls = || {
        let mut acls = uniproxy_acl::cond::AclSet::new();
        acls.add_line("acl admin path_beg /admin").unwrap();
        acls.add_line("acl inside src 10.0.0.0/8").unwrap();
        acls
    };
    let found = |line: &str| {
        let set = uniproxy_rules::RuleSet::parse(&[(line, uniproxy_rules::Pos { file: "t".into(), line: 1 })], &acls(), Phase::Request).unwrap();
        set.easy_to_bypass().map(|(_, fetch)| fetch).next()
    };
    assert_eq!(found("deny if { path_beg /admin }"), Some("path"));
    assert_eq!(found("deny if admin !{ src 10.0.0.0/8 }"), Some("path"));
    assert_eq!(found("auth if { url_param(x) 1 }"), Some("url_param"));
    assert_eq!(found("tarpit unless !admin"), Some("path"));
    assert_eq!(found("silent-drop if { query -m found }"), Some("query"));
    // The ACLs that others are made of, and pages that say no.
    for line in ["deny if { acl(admin) }", "deny if { acl(!inside,admin) }", "deny if !{ acl(!admin) }", "deny unless { acl(!admin) }"] {
        assert_eq!(found(line), Some("path"), "{line}");
    }
    assert_eq!(found("return status 403 if admin"), Some("path"));
    assert_eq!(found("return status 401 hdr x no-warn if { url_param(x) 1 }"), Some("url_param"), "it is the value of a header");
    assert_eq!(found("auth realm no-warn if admin"), Some("path"));
    for sound in ["deny unless admin", "deny if !admin", "deny if { src 10.0.0.0/8 }", "allow if admin", "deny", "return status 200 if admin", "deny no-warn if admin", "set-header x 1 if admin", "return status 404 if admin",
        "deny no-warn status 403 if admin", "deny status 403 no-warn hdr x y if admin", "auth no-warn realm x if admin", "silent-drop rst-ttl 3 no-warn if admin",
        "deny if { acl(!admin) }", "deny unless { acl(admin) }", "deny if !{ acl(admin) }", "deny if { acl(inside) }"] {
        assert_eq!(found(sound), None, "{sound}");
    }
}
