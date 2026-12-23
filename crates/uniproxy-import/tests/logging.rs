//! Logging: global log, log-tag and maxconn; log-format and option httplog/httpslog in sections.
//! The format and tag are one value per process: the first frontend's, with a warning about others.
use crate::common;
use common::*;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

fn site_with(global: &str, frontend_extra: &str, backend_extra: &str) -> String {
    format!(
        "{global}\
         frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         {frontend_extra}\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend_extra}\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn global_log_targets_disable_stdout_and_keep_order() {
    let g = "global\n    log 127.0.0.1:514 local0 info\n    log /dev/log local1\n";
    let (cfg, _) = ok(&site_with(g, "", ""));
    assert_eq!(cfg.log.access, AccessLog::Off, "цели заменяют stdout, как в HAProxy");
    let texts: Vec<&str> = cfg.log.targets.iter().map(|t| t.text.as_str()).collect();
    assert_eq!(texts, ["127.0.0.1:514 local0 info", "/dev/log local1"]);
}

#[test]
fn global_log_tag_maps_to_tag() {
    let (cfg, _) = ok(&site_with("global\n    log-tag mytag\n", "", ""));
    assert_eq!(cfg.log.tag, "mytag");
}

#[test]
fn global_log_send_hostname_without_name_is_the_default() {
    let (cfg, _) = ok(&site_with("global\n    log-send-hostname\n", "", ""));
    assert_eq!(cfg.log.send_hostname, SendHostname::Default);
}

#[test]
fn global_log_send_hostname_with_name_is_that_name() {
    let (cfg, _) = ok(&site_with("global\n    log-send-hostname edge-7\n", "", ""));
    assert_eq!(cfg.log.send_hostname, SendHostname::Name("edge-7".into()));
}

#[test]
fn log_send_hostname_with_a_space_in_the_name_is_error() {
    let d = fail(&site_with("global\n    log-send-hostname \"a b\"\n", "", ""));
    assert!(has_error(&d, 2, "log-send-hostname"), "{d:#?}");
}

#[test]
fn log_format_sd_is_kept_with_its_escapes() {
    let line = "    log-format-sd [exampleSDID@1234\\ bytes=\\\"%B\\\"]\n";
    let (cfg, _) = ok(&site_with("global\n    log 10.0.0.5:514 format rfc5424 local0\n", line, ""));
    assert_eq!(cfg.log.format_sd.as_deref(), Some("[exampleSDID@1234 bytes=\"%B\"]"));
    // Without such a target it does nothing, in HAProxy as well.
    let (cfg, diags) = ok(&site_with("global\n    log 10.0.0.5:514 local0\n", line, ""));
    assert_eq!(cfg.log.format_sd, None);
    assert!(diags.iter().any(|d| d.message.contains("log-format-sd не переносится")), "{diags:#?}");
}

#[test]
fn log_format_sd_not_starting_with_bracket_is_error() {
    let d = fail(&site_with("", "    log-format-sd \"id@1 k=%B\"\n", ""));
    assert!(has_error(&d, 5, "log-format-sd"), "{d:#?}");
}

#[test]
fn global_maxconn_maps_to_limits() {
    let (cfg, _) = ok(&site_with("global\n    maxconn 5000\n", "", ""));
    assert_eq!(cfg.limits.max_connections, 5000);
}

#[test]
fn global_maxconn_out_of_range_is_error() {
    let d = fail(&site_with("global\n    maxconn 0\n", "", ""));
    assert!(has_error(&d, 2, "maxconn"), "{d:#?}");
}

#[test]
fn global_log_ring_is_refused() {
    let d = fail(&site_with("global\n    log ring@buf local0\n", "", ""));
    assert!(has_error(&d, 2, "ring@"), "{d:#?}");
}

#[test]
fn log_tag_with_bad_characters_is_error() {
    let d = fail(&site_with("global\n    log-tag \"bad tag!\"\n", "", ""));
    assert!(has_error(&d, 2, "log-tag"), "{d:#?}");
}

#[test]
fn option_httplog_sets_httplog_format() {
    let (cfg, _) = ok(&site_with("", "    option httplog\n", ""));
    assert_eq!(cfg.log.format, LogFormat::Haproxy("httplog".into()));
}

#[test]
fn option_httplog_clf_sets_clf_format() {
    let (cfg, _) = ok(&site_with("", "    option httplog clf\n", ""));
    assert_eq!(cfg.log.format, LogFormat::Haproxy("clf".into()));
}

#[test]
fn option_httpslog_sets_httpslog_format() {
    let (cfg, _) = ok(&site_with("", "    option httpslog\n", ""));
    assert_eq!(cfg.log.format, LogFormat::Haproxy("httpslog".into()));
}

#[test]
fn log_format_string_is_kept_as_written() {
    let fmt = "    log-format \"%ci [%tr] %HM %HU %ST\"\n";
    let (cfg, _) = ok(&site_with("", fmt, ""));
    assert_eq!(cfg.log.format, LogFormat::Haproxy("%ci [%tr] %HM %HU %ST".into()));
}

#[test]
fn the_first_of_two_different_log_formats_is_taken_with_a_warning() {
    let mut src = tcp_with("", "    option tcplog\n");
    src.push_str("listen more\n    bind :5433\n    mode tcp\n    log-format \"%ci %B\"\n    server d1 10.0.0.9:5432\n");
    let (cfg, diags) = ok(&src);
    assert_eq!(cfg.log.tcp_format, LogFormat::Haproxy("tcplog".into()));
    assert!(diags.iter().any(|d| d.line == 9 && d.message.contains("формат журнала")), "{diags:#?}");
}

#[test]
fn log_format_repeated_with_same_value_is_fine() {
    let src = site_with("", "    option httplog\n", "    option httplog\n");
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.log.format, LogFormat::Haproxy("httplog".into()));
}

#[test]
fn log_global_inside_a_section_is_silent() {
    let (_, diags) = ok(&site_with("", "", "    log global\n"));
    assert!(diags.is_empty(), "{diags:#?}");
}

#[test]
fn log_target_inside_a_section_is_warning_not_error() {
    let src = site_with("", "", "    log 127.0.0.1:514 local0\n");
    let (_, diags) = ok(&src);
    assert!(diags.iter().any(|d| d.severity == Severity::Warning && d.line == 8), "{diags:#?}");
}

#[test]
fn option_dontlog_normal_maps_to_site_option() {
    let (cfg, _) = ok(&site_with("", "    option dontlog-normal\n", ""));
    assert!(site(&cfg, "a.example.com").options.dontlog_normal);
}

#[test]
fn option_dontlognull_needs_no_diagnostic() {
    let (_, diags) = ok(&site_with("", "    option dontlognull\n", ""));
    assert!(diags.is_empty(), "{diags:#?}");
}

#[test]
fn no_log_when_nothing_is_configured() {
    let (cfg, _) = ok(&site_with("", "", ""));
    assert_eq!(cfg.log.access, AccessLog::Stdout);
    assert!(cfg.log.targets.is_empty());
    assert_eq!(cfg.log.tag, "uniproxy");
}

fn tcp_with(top: &str, extra: &str) -> String {
    format!("{top}listen db\n    bind :5432\n    mode tcp\n{extra}    server d1 10.0.1.1:5432\n")
}

#[test]
fn a_tcp_section_logs_if_it_has_a_log_line() {
    let logging = |extra: &str| ok(&tcp_with("", extra)).0.tcp[0].logging;
    let on = TcpLogging { on: true, dontlog_normal: false, dontlog_null: false };
    assert_eq!(logging(""), TcpLogging { on: false, ..on });
    assert_eq!(logging("    log global\n"), on);
    assert_eq!(logging("    log global\n    no log\n"), TcpLogging { on: false, ..on });
    let quiet = "    log global\n    option dontlognull\n    option dontlog-normal\n";
    assert_eq!(logging(quiet), TcpLogging { on: true, dontlog_normal: true, dontlog_null: true });
}

#[test]
fn sites_and_tcp_sections_have_a_format_each() {
    let formats = |top: &str, extra: &str| {
        let log = ok(&tcp_with(top, extra)).0.log;
        (log.format, log.tcp_format)
    };
    let named = |f: &str| LogFormat::Haproxy(f.into());
    assert_eq!(formats("", "    option tcplog\n"), (LogFormat::Default, named("tcplog")));
    assert_eq!(formats("", "    option tcplog clf\n"), (LogFormat::Default, named("clf")));
    assert_eq!(formats("", "    log-format \"%ci %B\"\n"), (LogFormat::Default, named("%ci %B")));
    // `option httplog` from the defaults: HAProxy takes tcplog for a TCP section.
    assert_eq!(formats("defaults\n    option httplog\n", ""), (LogFormat::Default, named("tcplog")));
    let site = site_with("", "    option httplog\n", "");
    assert_eq!(formats(&site, "    option tcplog\n"), (named("httplog"), named("tcplog")));
}

#[test]
fn log_separate_errors_of_any_frontend_is_for_the_whole_log() {
    let separate = |extra: &str| ok(&tcp_with("defaults\n    option log-separate-errors\n", extra)).0.log.separate_errors;
    assert!(separate(""));
    assert!(!separate("    no option log-separate-errors\n"));
}
