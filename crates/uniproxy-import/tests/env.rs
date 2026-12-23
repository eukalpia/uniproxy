//! `setenv`, `presetenv`, `unsetenv`, `resetenv` in the global section, and `${VAR}` in quotes:
//! the importer applies them while it reads the file, as HAProxy does.

use crate::common;
use common::*;
use uniproxy_import::Severity;

/// A frontend `web` on :8080 in HTTP mode that sends everything to `app`, after `global` and
/// `defaults`; `backend` is the `backend app` section.
fn with_frontend(global: &str, backend: &str) -> String {
    format!("{global}defaults\n\x20   mode http\nfrontend web\n\x20   bind :8080\n\x20   default_backend app\n{backend}")
}

#[test]
fn setenv_is_seen_by_the_lines_after_it() {
    let src = with_frontend("global\n\x20   setenv BACKEND_PORT 8081\n", "backend app\n\x20   server s1 \"10.0.0.1:${BACKEND_PORT}\"\n");
    let (cfg, _) = ok(&src);
    assert!(format!("{cfg:?}").contains("10.0.0.1:8081"));
}

#[test]
fn a_line_before_setenv_keeps_the_default() {
    let src = with_frontend("global\n\x20   setenv PORT_X 1\n", "backend app\n\x20   server s1 \"10.0.0.1:${PORT_Y-8082}\"\n");
    let (cfg, _) = ok(&src);
    assert!(format!("{cfg:?}").contains("10.0.0.1:8082"));
}

#[test]
fn presetenv_keeps_a_value_that_is_already_set() {
    let src = with_frontend("global\n\x20   setenv PORT_X 8083\n\x20   presetenv PORT_X 9999\n", "backend app\n\x20   server s1 \"10.0.0.1:${PORT_X}\"\n");
    let (cfg, _) = ok(&src);
    assert!(format!("{cfg:?}").contains("10.0.0.1:8083"));
}

#[test]
fn unsetenv_removes_the_variable_for_the_lines_after_it() {
    let src = with_frontend("global\n\x20   setenv PORT_X 8084\n\x20   unsetenv PORT_X NEVER_SET\n", "backend app\n\x20   server s1 \"10.0.0.1:${PORT_X-8085}\"\n");
    let (cfg, _) = ok(&src);
    assert!(format!("{cfg:?}").contains("10.0.0.1:8085"));
}

#[test]
fn resetenv_with_no_names_clears_everything_set_before_it() {
    let src = with_frontend("global\n\x20   setenv PORT_X 8086\n\x20   resetenv\n", "backend app\n\x20   server s1 \"10.0.0.1:${PORT_X-8087}\"\n");
    let (cfg, _) = ok(&src);
    assert!(format!("{cfg:?}").contains("10.0.0.1:8087"));
}

#[test]
fn an_undefined_variable_is_an_empty_string_with_a_warning() {
    let src = "backend app\n\
               \x20   server s1 \"10.0.0.1:${UNIPROXY_TEST_SURELY_UNSET_VAR}\"\n";
    let c = conv(src);
    assert!(has_warning(&c.diagnostics, 2, "UNIPROXY_TEST_SURELY_UNSET_VAR"));
    assert!(c.diagnostics.iter().any(|d| d.severity == Severity::Error));
}

#[test]
fn setenv_without_a_value_is_an_error_at_its_line() {
    let src = "global\n\
               \x20   setenv ONLY_NAME\n";
    let d = fail(src);
    assert!(has_error(&d, 2, "setenv"));
}

#[test]
fn setenv_with_a_bad_name_is_an_error() {
    let src = "global\n\
               \x20   setenv 1BAD value\n";
    let d = fail(src);
    assert!(has_error(&d, 2, "неверное имя"));
}

#[test]
fn an_expanded_rule_keeps_its_expanded_text() {
    let src = "global\n\
               \x20   setenv HDR_NAME X-Env\n\
               defaults\n\
               \x20   mode http\n\
               frontend web\n\
               \x20   bind :8080\n\
               \x20   http-request set-header \"${HDR_NAME}\" yes\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let yaml = conv(src).yaml.expect("yaml");
    assert!(yaml.contains("\"x-env\": \"yes\""), "{yaml}");
}
