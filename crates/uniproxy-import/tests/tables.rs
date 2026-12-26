//! Stick tables and the rules that use them, from HAProxy configurations: every declared table goes
//! over under its section's name, and the rules that track and count go over as they are written,
//! with the section's own table named where HAProxy names none.

use crate::common::*;

use uniproxy_import::Severity;

fn texts(v: &[uniproxy_config::model::RuleText]) -> Vec<&str> {
    v.iter().map(|r| r.text.as_str()).collect()
}

/// (a): the abuse pattern of a frontend, with a second table in a backend that has no servers.
#[test]
fn abuse_protection_with_two_tables_goes_over_as_written() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   stick-table type ip size 1k expire 10m store http_req_rate(10s),gpc0\n\
        \x20   acl abuse src_http_req_rate gt 100\n\
        \x20   acl flagged src_get_gpc0(marks) gt 0\n\
        \x20   http-request track-sc0 src\n\
        \x20   http-request track-sc1 src table marks\n\
        \x20   http-request deny deny_status 429 if abuse or flagged\n\
        \x20   http-request sc-inc-gpc0(1) if { path /bad }\n\
        \x20   default_backend app\n\
        backend marks\n\
        \x20   mode http\n\
        \x20   stick-table type ip size 1k expire 1h store gpc0\n\
        backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let names: Vec<&str> = cfg.stick_tables.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["web", "marks"], "both tables, under their section names");
    assert_eq!(cfg.stick_tables[0].store, ["http_req_rate(10s)", "gpc0"], "no server_id: no stick line");
    let s = site(&cfg, "*");
    assert_eq!(
        texts(&s.http_request),
        [
            "track-sc0 src table web",
            "track-sc1 src table marks",
            "deny deny_status 429 if abuse or flagged",
            "sc-inc-gpc0(1) if { path /bad }",
        ]
    );
    let acls: Vec<&str> = s.acls.iter().map(|a| a.body.text.as_str()).collect();
    assert_eq!(acls, ["src_http_req_rate(web) gt 100", "src_get_gpc0(marks) gt 0"]);
}

/// (b): a TCP listener that refuses a source with more than five open connections.
#[test]
fn tcp_connection_limit_per_source_goes_over_as_written() {
    let src = "backend tcpt\n\
        \x20   mode tcp\n\
        \x20   stick-table type ip size 1k expire 1m store conn_cur\n\
        frontend pg\n\
        \x20   bind :5432\n\
        \x20   mode tcp\n\
        \x20   acl busy src_conn_cur(tcpt) gt 5\n\
        \x20   tcp-request connection track-sc0 src table tcpt\n\
        \x20   tcp-request connection reject if busy\n\
        \x20   default_backend db\n\
        backend db\n\
        \x20   mode tcp\n\
        \x20   server d1 10.0.5.1:5432\n";
    let (cfg, _) = ok(src);
    assert_eq!(cfg.stick_tables.len(), 1);
    assert_eq!(cfg.stick_tables[0].name, "tcpt");
    let l = &cfg.tcp[0];
    assert_eq!(texts(&l.tcp_request), ["connection track-sc0 src table tcpt", "connection reject if busy"]);
    assert_eq!(l.acls[0].body.text, "src_conn_cur(tcpt) gt 5");
}

/// (c): the documented pattern: track by source, deny on the error rate, count the 404s in gpc0.
#[test]
fn error_rate_and_gpc0_pattern_goes_over_as_written() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   stick-table type ip size 1m expire 1h store http_err_rate(10s),gpc0_rate(1m)\n\
        \x20   http-request track-sc0 src\n\
        \x20   http-request deny if { sc0_http_err_rate gt 20 }\n\
        \x20   http-request deny if { sc0_gpc0_rate gt 5 }\n\
        \x20   http-response sc-inc-gpc0(0) if { status 404 }\n\
        \x20   default_backend app\n\
        backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "*");
    assert_eq!(
        texts(&s.http_request),
        ["track-sc0 src table web", "deny if { sc0_http_err_rate gt 20 }", "deny if { sc0_gpc0_rate gt 5 }"]
    );
    assert_eq!(texts(&s.http_response), ["sc-inc-gpc0(0) if { status 404 }"]);
}

/// (d): tracking in a backend uses the backend's own table, and goes into the route like the
/// backend's other `http-request` rules.
#[test]
fn track_in_a_backend_uses_the_backends_own_table() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   default_backend app\n\
        backend app\n\
        \x20   mode http\n\
        \x20   stick-table type ip size 1k expire 1m store http_req_rate(10s)\n\
        \x20   http-request track-sc0 src\n\
        \x20   http-request deny if { sc0_http_req_rate gt 5 }\n\
        \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(cfg.stick_tables[0].name, "app");
    let r = &cfg.sites[0].routes[0];
    assert_eq!(texts(&r.http_request), ["track-sc0 src table app", "deny if { sc0_http_req_rate gt 5 }"]);
}

/// (e): the other key expressions carry over, each with the section's own table. One configuration
/// per key: UniProxy serves one HTTP address, so the frontends cannot sit side by side.
#[test]
fn other_key_expressions_carry_over_with_their_tables() {
    let case = |ttype: &str, track: &str| {
        let src = format!(
            "frontend fe\n\
            \x20   bind :8081\n\
            \x20   mode http\n\
            \x20   stick-table type {ttype} size 1k expire 1m store http_req_rate(10s)\n\
            \x20   http-request {track}\n\
            \x20   default_backend app\n\
            backend app\n\
            \x20   mode http\n\
            \x20   server s1 10.0.0.1:8080\n"
        );
        let (cfg, _) = ok(&src);
        texts(&site(&cfg, "*").http_request).into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    let header = case("string len 64", "track-sc0 hdr(x-api-key)");
    assert_eq!(header, ["track-sc0 hdr(x-api-key) table fe"]);
    let net = case("ip", "track-sc0 src,ipmask(24)");
    assert_eq!(net, ["track-sc0 src,ipmask(24) table fe"]);
}

/// `base32+src` is HAProxy's key and the importer carries it, but UniProxy does not know the
/// expression yet: the rule is then an error with its line, not something dropped.
#[test]
fn base32_src_is_refused_by_uniproxy_and_says_so_at_its_line() {
    let src = "frontend fe\n\
        \x20   bind :8081\n\
        \x20   mode http\n\
        \x20   stick-table type binary len 4 size 1k expire 1m store http_req_rate(10s)\n\
        \x20   http-request track-sc0 base32+src\n\
        \x20   default_backend app\n\
        backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 5, "base32+src"), "{d:#?}");
}

/// (f): a table that nothing declares is an error, at the line that names it.
#[test]
fn an_unknown_table_is_an_error_with_its_line() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   stick-table type ip size 1k expire 1m store http_req_rate(10s)\n\
        \x20   http-request track-sc0 src\n\
        \x20   http-request track-sc1 src table nosuch\n\
        \x20   default_backend app\n\
        backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 6, "nosuch"), "{d:#?}");
}

/// The table of a section may stand below the rules that mean it: HAProxy looks for it at the end.
#[test]
fn a_table_below_its_rules_is_found() {
    let src = "frontend pg\n\
        \x20   bind :5432\n\
        \x20   mode tcp\n\
        \x20   tcp-request connection track-sc0 src\n\
        \x20   tcp-request connection reject if { src_conn_rate gt 10 }\n\
        \x20   stick-table type ip size 1k expire 1m store conn_rate(10s)\n\
        \x20   default_backend db\n\
        backend db\n\
        \x20   mode tcp\n\
        \x20   server d1 10.0.0.5:5432\n";
    let (cfg, _) = ok(src);
    assert_eq!(texts(&cfg.tcp[0].tcp_request), ["connection track-sc0 src table pg", "connection reject if { src_conn_rate(pg) gt 10 }"]);
}

/// A section without a table of its own has none to mean.
#[test]
fn a_fetch_without_a_table_needs_one_in_its_section() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   http-request deny if { src_http_req_rate gt 100 }\n\
        \x20   http-request set-header X-Port %[src_port] if { src_port gt 1024 }\n\
        \x20   default_backend app\n\
        backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 4, "src_http_req_rate"), "{d:#?}");
    assert!(!has_error(&d, 5, ""), "{d:#?}");
}

/// What UniProxy cannot do with a table is a warning, and an error for the rules that need it.
#[test]
fn a_table_with_an_unsupported_parameter_is_missed_only_by_its_rules() {
    let web = |rule: &str| format!("frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   stick-table type ip size 1k expire 1m store http_req_rate(10s) write-to other\n\
        {rule}\
        \x20   default_backend app\n\
        backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n");
    let (cfg, d) = ok(&web(""));
    assert!(cfg.stick_tables.is_empty());
    assert!(d.iter().any(|x| x.severity == Severity::Warning && x.message.contains("write-to")), "{d:#?}");
    let d = fail(&web("    http-request track-sc0 src\n"));
    assert!(has_error(&d, 5, "web"), "{d:#?}");
}

/// `track-sc` is not an action of `http-after-response` in HAProxy (`http_after_res_actions`), so the
/// rule is refused at its line, as HAProxy refuses it.
#[test]
fn track_in_http_after_response_is_refused_at_its_line() {
    let src = "frontend web\n\
        \x20   bind :8080\n\
        \x20   mode http\n\
        \x20   stick-table type ip size 1k expire 1m store http_req_rate(10s)\n\
        \x20   http-after-response track-sc0 src\n\
        \x20   default_backend app\n\
        backend app\n\
        \x20   mode http\n\
        \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 5, "track-sc0"), "{d:#?}");
}

#[test]
fn the_key_of_servers_and_the_blocks_of_bytes_go_with_the_table() {
    let web = |more: &str| format!("frontend web\n    bind :8080\n    mode http\n    stick-table type ip size 1k expire 1m store bytes_out_rate(1h) {more}\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n");
    let of = |more: &str| {
        let t = ok(&web(more)).0.stick_tables[0].clone();
        (t.brates_factor, t.servers_by_address)
    };
    assert_eq!((of(""), of("brates-factor 16 srvkey addr"), of("srvkey name")), ((1, false), (16, true), (1, false)));
    for more in ["brates-factor 0", "brates-factor 2000", "srvkey id", "srvkey"] {
        assert!(has_error(&fail(&web(more)), 4, more.split(' ').next().unwrap()), "{more}");
    }
}
