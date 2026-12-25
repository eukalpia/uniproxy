//! `log_profiles`: the lines of `do-log profile <name>`, by rule set.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(block: &str) -> Result<Config, String> {
    let src = format!("{block}\ntcp:\n  - listen: \":1\"\n    to: [\"a:1\"]\n");
    from_yaml(&src, "t.yaml").map_err(|e| format!("{e:?}"))
}

#[test]
fn a_profile_says_per_rule_set_whether_to_drop_or_what_format_to_use() {
    let c = load("log_profiles:\n  audit:\n    http_request: {format: \"%ci %HU\"}\n    http_response: {drop: true}\n").unwrap();
    let (name, p) = &c.log_profiles[0];
    assert_eq!(name, "audit");
    assert_eq!(p.request, Some(ProfileLine { drop: false, format: Some(LogFormat::Haproxy("%ci %HU".into())) }));
    assert_eq!(p.response, Some(ProfileLine { drop: true, format: None }));
    assert_eq!(p.after_response, None);
}

#[test]
fn a_profile_with_an_unknown_key_is_an_error_with_its_place() {
    let err = load("log_profiles:\n  audit:\n    http_request: {frmt: \"%ci\"}\n").unwrap_err();
    assert!(err.contains("frmt"), "{err}");
}

#[test]
fn steps_block_gives_each_step_its_line_and_any_is_kept_too() {
    let c = load("log_profiles:\n  audit:\n    steps:\n      accept: {format: \"ACC %ci\"}\n      close: {drop: true}\n      any: {format: \"ANY %ci\"}\n      tcp_req_cont: {format: \"CONT %ci\"}\n").unwrap();
    let (_, p) = &c.log_profiles[0];
    let line = |step: LogStep| p.steps.iter().find(|(s, _)| *s == step).map(|(_, l)| l.clone());
    assert_eq!(line(LogStep::Accept), Some(ProfileLine { drop: false, format: Some(LogFormat::Haproxy("ACC %ci".into())) }));
    assert_eq!(line(LogStep::Close), Some(ProfileLine { drop: true, format: None }));
    assert_eq!(line(LogStep::Any), Some(ProfileLine { drop: false, format: Some(LogFormat::Haproxy("ANY %ci".into())) }));
    assert_eq!(line(LogStep::TcpReqCont).map(|l| l.format), Some(Some(LogFormat::Haproxy("CONT %ci".into()))));
    assert_eq!(line(LogStep::Request), None);
    assert_eq!(p.request, None);
}

#[test]
fn a_step_named_twice_is_an_error_and_so_is_an_unknown_step() {
    // The same rule set, once at the top and once in steps.
    let err = load("log_profiles:\n  audit:\n    http_request: {drop: true}\n    steps: {http_request: {drop: true}}\n").unwrap_err();
    assert!(err.contains("http_request"), "{err}");
    let err = load("log_profiles:\n  audit:\n    steps: {nope: {drop: true}}\n").unwrap_err();
    assert!(err.contains("nope"), "{err}");
}

#[test]
fn a_profile_format_may_be_plain_text_with_a_space_but_a_single_word_is_checked() {
    let c = load("log_profiles:\n  audit:\n    steps: {accept: {format: \"connection opened\"}}\n").unwrap();
    assert_eq!(c.log_profiles[0].1.steps[0].1.format, Some(LogFormat::Haproxy("connection opened".into())));
    // A typing error in a format name is an error, with the names that exist.
    let err = load("log_profiles:\n  audit:\n    steps: {accept: {format: \"htplog\"}}\n").unwrap_err();
    assert!(err.contains("htplog") && err.contains("httplog"), "{err}");
}
