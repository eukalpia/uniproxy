//! `expect` options (`min-recv`, `comment`, `ok-status`, `error-status`, `tout-status`) of
//! http-check and tcp-check, and `http-check send-state`.

use crate::common::*;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

fn app(backend: &str, servers: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend}{servers}"
    )
}

const SERVERS: &str = "    server s1 10.0.0.1:8080 check\n";

fn health(src: &str) -> HealthCheck {
    let (cfg, _) = ok(src);
    only_proxy(&cfg, "a.example.com").health
}

fn line_of(src: &str, start: &str) -> usize {
    src.lines().position(|l| l.starts_with(start)).unwrap() + 1
}

fn http_rules(rules: &[&str]) -> Vec<HttpRule> {
    let lines: String = rules.iter().map(|r| format!("    http-check expect {r}\n")).collect();
    health(&app(&format!("    option httpchk GET /up\n{lines}"), SERVERS)).expect
}

fn opts(min_recv: Option<u32>, drain_on_match: bool, drain_on_mismatch: bool) -> ExpectOpts {
    ExpectOpts { min_recv, drain_on_match, drain_on_mismatch }
}

#[test]
fn the_options_stand_before_the_match_or_after_it() {
    let r = http_rules(&[
        "min-recv 4 ok-status L7OKC error-status L7RSP tout-status L7TOUT status 200",
        "string up min-recv 0 comment up-wanted error-status l7okc",
        "min-recv -1 rstatus ^2",
    ]);
    assert_eq!((&r[0].opts, &r[0].test), (&opts(Some(4), true, false), &HttpTest::Status(vec![(200, 200)])));
    assert_eq!((&r[1].opts, &r[1].test), (&opts(Some(0), false, true), &HttpTest::String(b"up".to_vec())));
    assert_eq!(r[1].comment.as_deref(), Some("up-wanted"));
    assert_eq!((&r[2].opts, &r[2].test), (&opts(None, false, false), &HttpTest::RStatus("^2".into())));
}

#[test]
fn header_rules_take_a_name_a_value_and_the_ways_to_compare_them() {
    let r = http_rules(&["hdr name x-up", "! hdr name -m beg X- value -m reg ^(no|off)$ comment off", "fhdr name via value \"a, b\""]);
    let pattern = |how, text: &str| Pattern { how, text: text.into() };
    assert_eq!(r[0].test, HttpTest::Header { name: Pattern::is("x-up"), value: None, whole: false });
    let (name, value) = (pattern(PatternHow::Begins, "X-"), pattern(PatternHow::Regex, "^(no|off)$"));
    assert_eq!(r[1].test, HttpTest::Header { name, value: Some(value), whole: false });
    assert!(r[1].negate && r[1].comment.as_deref() == Some("off"));
    assert_eq!(r[2].test, HttpTest::Header { name: Pattern::is("via"), value: Some(Pattern::is("a, b")), whole: true });
}

/// HAProxy takes `!` by itself, in front of the word, and more than once.
#[test]
fn an_exclamation_mark_turns_the_rule_around() {
    let r = http_rules(&["! string down", "!string down", "!! string up", "! !string up"]);
    assert_eq!(r.iter().map(|r| r.negate).collect::<Vec<_>>(), [true, true, false, false]);
}

#[test]
fn what_is_wrong_with_a_rule_is_an_error_at_its_line() {
    for (rule, why) in [
        ("status 200 min-recv", "min-recv: нужно значение"),
        ("status 200 min-recv 100000", "min-recv 100000"),
        ("status 200 string up", "только один образец"),
        ("min-recv 4", "нужен образец"),
        ("status", "status: нужен образец"),
        ("status 200-20", "код \"200-20\" не разобран"),
        ("header x-up", "header: не переносится"),
        ("hdr x-up", "переносится только name"),
        ("hdr name -m like x-up", "-m like"),
        ("hdr name x-up value-lf %[var(check.id)]", "value-lf не переносится"),
        ("string-lf %[var(check.id)]", "string-lf: не переносится"),
        ("error-status L4OK status 200", "статуса L4OK здесь нет"),
        ("binary 00 ", "binary: не переносится"),
    ] {
        let src = app(&format!("    option httpchk GET /up\n    http-check expect {rule}\n"), SERVERS);
        let d = fail(&src);
        assert!(has_error(&d, line_of(&src, "    http-check expect"), why), "{rule}: {d:#?}");
    }
}

#[test]
fn a_comment_before_the_match_is_the_comment_of_that_rule_only() {
    let backend = "    option httpchk GET /up\n    http-check expect comment one status 200\n    http-check expect status 201\n";
    let h = health(&app(backend, SERVERS));
    assert_eq!(h.expect[0].comment.as_deref(), Some("one"));
    assert_eq!(h.expect[1].comment, None);
}

#[test]
fn unknown_status_name_is_an_error_at_its_line() {
    let backend = "    option httpchk GET /up\n    http-check expect ok-status L7BOGUS status 200\n";
    let src = app(backend, SERVERS);
    let d = fail(&src);
    assert!(has_error(&d, line_of(&src, "    http-check expect ok-status"), "L7BOGUS"), "{d:#?}");
}

#[test]
fn log_only_options_are_dropped_with_a_warning() {
    let backend = "    option httpchk GET /up\n    http-check expect on-error \"%H\" status 200\n";
    let src = app(backend, SERVERS);
    let (cfg, d) = ok(&src);
    let _ = cfg;
    assert!(has_warning(&d, line_of(&src, "    http-check expect on-error"), "не переносится"), "{d:#?}");
}

#[test]
fn a_tcp_expect_has_the_same_options_and_the_same_mark() {
    let backend = "    option tcp-check\n    tcp-check send PING\\r\\n\n    tcp-check expect min-recv 7 error-status L7OKC comment pong string +PONG\n    tcp-check expect ! binary 2d455252 min-recv 4\n";
    let h = health(&app(backend, SERVERS));
    let pong = TcpExpect::String(b"+PONG".to_vec());
    assert_eq!(h.tcp_steps[1], TcpStep::Expect(pong, Some("pong".into()), opts(Some(7), false, true)));
    // What can be written as text is written so.
    let err = TcpExpect::Not(Box::new(TcpExpect::Binary(b"-ERR".to_vec())));
    assert_eq!(h.tcp_steps[2], TcpStep::Expect(err, None, opts(Some(4), false, false)));
}

#[test]
fn http_check_send_state_sets_the_flag() {
    let backend = "    option httpchk GET /up\n    http-check send-state\n";
    assert!(health(&app(backend, SERVERS)).send_state);
    assert!(!health(&app("    option httpchk GET /up\n", SERVERS)).send_state);
}

#[test]
fn send_state_in_a_tcp_check_is_a_warning() {
    let backend = "    option tcp-check\n    http-check send-state\n";
    let (_, d) = ok(&app(backend, SERVERS));
    assert!(d.iter().any(|x| x.severity == Severity::Warning && x.message.contains("http-check без option httpchk")), "{d:#?}");
}
