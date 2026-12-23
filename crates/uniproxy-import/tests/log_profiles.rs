//! `log-profile` sections and `log ... profile NAME`: the steps that carry over (close, error,
//! any), the tag and the sd of a profile, and the steps and keywords that do not.
use crate::common;
use common::*;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

const BACK: &str = "backend app\n    mode http\n    server s1 10.0.0.1:8080\n";

fn with_profile(profile: &str, frontend_log: &str) -> String {
    format!("{profile}global\nfrontend web\n    bind :8080\n    mode http\n    default_backend app\n{frontend_log}{BACK}")
}

#[test]
fn a_profile_gives_the_tag_the_error_format_and_the_sd_of_its_section() {
    let src = with_profile(
        "log-profile p\n    log-tag custom\n    on error format \"%ci: error\"\n    on any sd \"[x@1 a=1]\"\n",
        "    log 127.0.0.1:514 format rfc5424 local0 profile p\n",
    );
    let (cfg, _) = ok(&src);
    let log = cfg.sites[0].log.as_ref().unwrap();
    assert_eq!(log.tag.as_deref(), Some("custom"));
    assert_eq!(log.error_format, Some(LogFormat::Haproxy("%ci: error".into())));
    assert_eq!(log.format_sd.as_deref(), Some("[x@1 a=1]"));
}

#[test]
fn close_overrides_any_for_the_line_and_error_keeps_the_any_format() {
    let src = with_profile(
        "log-profile p\n    on any format \"ANY %HU\"\n    on close format \"%ST\"\n",
        "    log 127.0.0.1:514 local0 profile p\n",
    );
    let (cfg, _) = ok(&src);
    let log = cfg.sites[0].log.as_ref().unwrap();
    assert_eq!(log.format, Some(LogFormat::Haproxy("%ST".into())));
    assert_eq!(log.error_format, Some(LogFormat::Haproxy("ANY %HU".into())));
}

#[test]
fn a_profile_of_the_global_log_gives_its_tag() {
    let src = format!(
        "log-profile g\n    log-tag gtag\nglobal\n    log 127.0.0.1:514 local0 profile g\nfrontend web\n    bind :8080\n    mode http\n    default_backend app\n{BACK}"
    );
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.log.tag, "gtag");
}

#[test]
fn accept_request_connect_and_response_are_errors_that_say_why() {
    for step in ["accept", "request", "connect", "response"] {
        let d = fail(&with_profile(&format!("log-profile p\n    on {step} format \"x\"\n"), "    log 127.0.0.1:514 local0 profile p\n"));
        assert!(has_error(&d, 2, &format!("шаг журнала \"{step}\" не переносится")), "{step}: {d:#?}");
    }
}

#[test]
fn drop_is_an_error_that_says_why() {
    let d = fail(&with_profile("log-profile p\n    on error drop\n", "    log 127.0.0.1:514 local0 profile p\n"));
    assert!(has_error(&d, 2, "drop не переносится"), "{d:#?}");
}

#[test]
fn a_log_line_names_a_profile_that_is_declared() {
    let d = fail(&with_profile("", "    log 127.0.0.1:514 local0 profile nope\n"));
    assert!(has_error(&d, 6, "log-profile \"nope\" не объявлен"), "{d:#?}");
}

#[test]
fn a_section_has_one_profile() {
    let d = fail(&with_profile(
        "log-profile p\n    log-tag a\nlog-profile q\n    log-tag b\n",
        "    log 127.0.0.1:514 local0 profile p\n    log 127.0.0.1:515 local0 profile q\n",
    ));
    assert!(has_error(&d, 11, "уже подключён \"p\""), "{d:#?}");
}

#[test]
fn a_profile_with_a_format_on_the_global_log_is_an_error() {
    let src = "log-profile g\n    on any format \"%ST\"\nglobal\n    log 127.0.0.1:514 local0 profile g\nfrontend web\n    bind :8080\n    mode http\n    default_backend app\n";
    let d = fail(&format!("{src}{BACK}"));
    assert!(has_error(&d, 4, "у глобального журнала не переносится"), "{d:#?}");
}

#[test]
fn sd_of_a_profile_needs_an_rfc5424_target_in_its_section() {
    let src = with_profile("log-profile p\n    on any sd \"[x@1 a=1]\"\n", "    log 127.0.0.1:514 local0 profile p\n");
    let d = fail(&src);
    assert!(has_error(&d, 1, "sd в log-profile не действует"), "{d:#?}");
}

#[test]
fn a_warning_is_not_expected_for_a_valid_profile() {
    let src = with_profile("log-profile p\n    log-tag t\n", "    log 127.0.0.1:514 local0 profile p\n");
    let (_, d) = ok(&src);
    assert!(!d.iter().any(|x| x.severity == Severity::Error), "{d:#?}");
}
