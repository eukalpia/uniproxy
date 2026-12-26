//! Logging: global log, log-tag and maxconn; log-format and option httplog/httpslog in sections.
//! A frontend's own format, tag and targets are its sites' or listeners' settings.
use crate::common;
use common::*;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

/// The log settings of the site of `host`. Settings that the whole configuration shares are moved
/// to its `log` block, so a site without its own settings reads those.
fn site_log(cfg: &Config, host: &str) -> SiteLog {
    if let Some(own) = &site(cfg, host).log {
        return own.clone();
    }
    let top = |f: &LogFormat| (*f != LogFormat::Default).then(|| f.clone());
    SiteLog {
        global: true,
        format: top(&cfg.log.format),
        error_format: top(&cfg.log.error_format),
        format_sd: cfg.log.format_sd.clone(),
        tag: (cfg.log.tag != "uniproxy").then(|| cfg.log.tag.clone()),
        ..SiteLog::default()
    }
}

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
    let line = "    log global\n    log-format-sd [exampleSDID@1234\\ bytes=\\\"%B\\\"]\n";
    let (cfg, _) = ok(&site_with("global\n    log 10.0.0.5:514 format rfc5424 local0\n", line, ""));
    assert_eq!(site_log(&cfg, "a.example.com").format_sd.as_deref(), Some("[exampleSDID@1234 bytes=\"%B\"]"));
    // Without an rfc5424 target, global or of the frontend, it does nothing, in HAProxy as well.
    let (cfg, diags) = ok(&site_with("global\n    log 10.0.0.5:514 local0\n", line, ""));
    assert_eq!(site_log(&cfg, "a.example.com").format_sd, Some("[exampleSDID@1234 bytes=\"%B\"]".into()));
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
fn global_log_ring_needs_a_ring_section() {
    let d = fail(&site_with("global\n    log ring@buf local0\n", "", ""));
    assert!(has_error(&d, 2, "ring \"buf\" не объявлена"), "{d:#?}");
}

#[test]
fn log_tag_with_bad_characters_is_error() {
    let d = fail(&site_with("global\n    log-tag \"bad tag!\"\n", "", ""));
    assert!(has_error(&d, 2, "log-tag"), "{d:#?}");
}

#[test]
fn option_httplog_sets_httplog_format() {
    let (cfg, _) = ok(&site_with("", "    log global\n    option httplog\n", ""));
    assert_eq!(site_log(&cfg, "a.example.com").format, Some(LogFormat::Haproxy("httplog".into())));
}

#[test]
fn option_httplog_clf_sets_clf_format() {
    let (cfg, _) = ok(&site_with("", "    log global\n    option httplog clf\n", ""));
    assert_eq!(site_log(&cfg, "a.example.com").format, Some(LogFormat::Haproxy("clf".into())));
}

#[test]
fn option_httpslog_sets_httpslog_format() {
    let (cfg, _) = ok(&site_with("", "    log global\n    option httpslog\n", ""));
    assert_eq!(site_log(&cfg, "a.example.com").format, Some(LogFormat::Haproxy("httpslog".into())));
}

#[test]
fn log_format_string_is_kept_as_written() {
    let fmt = "    log global\n    log-format \"%ci [%tr] %HM %HU %ST\"\n";
    let (cfg, _) = ok(&site_with("", fmt, ""));
    assert_eq!(site_log(&cfg, "a.example.com").format, Some(LogFormat::Haproxy("%ci [%tr] %HM %HU %ST".into())));
}

#[test]
fn each_frontend_keeps_its_own_log_format() {
    let mut src = tcp_with("", "    log global\n    option tcplog\n");
    src.push_str("listen more\n    bind :5433\n    mode tcp\n    log global\n    log-format \"%ci %B\"\n    server d1 10.0.1.9:5432\n");
    let (cfg, diags) = ok(&src);
    assert_eq!(cfg.tcp[0].log.as_ref().and_then(|l| l.format.clone()), Some(LogFormat::Haproxy("tcplog".into())));
    assert_eq!(cfg.tcp[1].log.as_ref().and_then(|l| l.format.clone()), Some(LogFormat::Haproxy("%ci %B".into())));
    assert!(diags.is_empty(), "{diags:#?}");
}

#[test]
fn log_format_repeated_with_same_value_is_fine() {
    let src = site_with("", "    log global\n    option httplog\n", "    option httplog\n");
    let (cfg, _) = ok(&src);
    assert_eq!(site_log(&cfg, "a.example.com").format, Some(LogFormat::Haproxy("httplog".into())));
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
    let tcp_format = |top: &str, extra: &str| {
        let (cfg, _) = ok(&tcp_with(top, extra));
        // A listener's own format, or the one the whole configuration gives its listeners.
        cfg.tcp[0].log.as_ref().and_then(|l| l.format.clone()).or_else(|| Some(cfg.log.tcp_format.clone()))
    };
    let named = |f: &str| Some(LogFormat::Haproxy(f.into()));
    assert_eq!(tcp_format("", "    log global\n    option tcplog\n"), named("tcplog"));
    assert_eq!(tcp_format("", "    log global\n    option tcplog clf\n"), named("clf"));
    assert_eq!(tcp_format("", "    log global\n    log-format \"%ci %B\"\n"), named("%ci %B"));
    // `option httplog` from the defaults: HAProxy takes tcplog for a TCP section.
    assert_eq!(tcp_format("defaults\n    log global\n    option httplog\n", ""), named("tcplog"));
}

#[test]
fn log_separate_errors_of_any_frontend_is_for_the_whole_log() {
    let separate = |extra: &str| ok(&tcp_with("defaults\n    option log-separate-errors\n", extra)).0.log.separate_errors;
    assert!(separate(""));
    assert!(!separate("    no option log-separate-errors\n"));
}

#[test]
fn a_frontend_without_log_lines_writes_nothing_as_in_haproxy() {
    let (cfg, _) = ok(&site_with("", "    option httplog\n", ""));
    assert_eq!(site_log(&cfg, "a.example.com"), SiteLog { off: true, ..SiteLog::default() });
}

#[test]
fn log_lines_of_a_frontend_are_its_own_targets_and_global_is_kept_apart() {
    let (cfg, _) = ok(&site_with("", "    log 127.0.0.1:514 local1\n", ""));
    let log = site_log(&cfg, "a.example.com");
    assert!(!log.global);
    assert_eq!(log.targets.iter().map(|t| t.text.as_str()).collect::<Vec<_>>(), ["127.0.0.1:514 local1"]);
    let (cfg, _) = ok(&site_with("", "    log global\n    log 127.0.0.1:514 local1\n", ""));
    assert!(site_log(&cfg, "a.example.com").global);
}

#[test]
fn no_log_in_a_frontend_switches_the_site_off() {
    let (cfg, _) = ok(&site_with("", "    log global\n    no log\n", ""));
    assert!(site_log(&cfg, "a.example.com").off);
}

#[test]
fn log_tag_and_error_format_of_a_frontend_are_its_own() {
    let extra = "    log global\n    log-tag edge-api\n    error-log-format json\n";
    let (cfg, _) = ok(&site_with("", extra, ""));
    let log = site_log(&cfg, "a.example.com");
    assert_eq!(log.tag.as_deref(), Some("edge-api"));
    assert_eq!(log.error_format, Some(LogFormat::Json));
    assert_eq!(cfg.sites.len(), 1);
}

#[test]
fn log_global_with_an_unknown_target_in_a_backend_is_still_a_warning() {
    let (_, diags) = ok(&site_with("", "    log global\n", "    log 127.0.0.1:514 local0\n"));
    assert!(diags.iter().any(|d| d.message.contains("журнал бэкенда")), "{diags:#?}");
}

/// `loggers NAME` sections are named lists of targets; `log to NAME` names them from a frontend or the
/// global section, and a rule's `do-log ... to NAME` is carried over as it is written.
#[test]
fn loggers_sections_and_log_to_names_carry_over() {
    let g = "global\n    log 127.0.0.1:514 local0\n    log to audit\n\
             loggers audit\n    log 10.0.0.5:514 local1 info\nloggers pair\n    log 10.0.0.6:514 local2\n";
    let fe = "    log to audit,pair\n    http-request do-log profile p to audit\n";
    let (cfg, _) = ok(&site_with(g, fe, ""));
    assert_eq!(cfg.loggers.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["audit", "pair"]);
    assert_eq!(cfg.loggers[0].1[0].text, "10.0.0.5:514 local1 info");
    assert_eq!(cfg.log.to.iter().map(|t| t.text.as_str()).collect::<Vec<_>>(), ["audit"]);
    let own = site(&cfg, "a.example.com").log.clone().expect("the frontend has its own log line");
    assert_eq!(own.to.iter().map(|t| t.text.as_str()).collect::<Vec<_>>(), ["audit", "pair"]);
    let rules = &site(&cfg, "a.example.com").http_request;
    assert!(rules.iter().any(|r| r.text == "do-log profile p to audit"), "{rules:?}");
}

/// `no log` takes back all that `defaults` say of where the lines go, and as what.
#[test]
fn no_log_forgets_the_lists_and_the_profile() {
    let src = "log-profile old\n    on any format old\nloggers audit\n    log 10.0.0.5:514 local1\ndefaults\n    mode http\n    log to audit\n    log 127.0.0.1:514 local0 profile old\n\
               frontend web\n    bind :80\n    no log\n    log 127.0.0.2:514 local0\n    default_backend app\n\
               frontend quiet\n    bind :81\n    no log\n    default_backend app\n\
               backend app\n    server s1 10.0.0.1:80\n";
    let (cfg, _) = ok(src);
    let logs: Vec<_> = cfg.sites.iter().map(|s| s.log.clone().unwrap()).collect();
    assert_eq!(logs[0].targets.iter().map(|t| t.text.as_str()).collect::<Vec<_>>(), ["127.0.0.2:514 local0"]);
    assert!(logs[0].to.is_empty() && logs[0].format.is_none() && !logs[0].off, "{:?}", logs[0]);
    assert!(logs[1].off && logs[1].to.is_empty(), "{:?}", logs[1]);
}
