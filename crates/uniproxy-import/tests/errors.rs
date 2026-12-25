//! Ошибки и предупреждения: строка HAProxy-конфига указана точно, опасные вещи — ошибки.

use crate::common;
use common::*;
use uniproxy_import::Severity;

const BASE: &str = "frontend web\n\
    \x20   bind :8080\n\
    \x20   mode http\n\
    \x20   acl h hdr(host) -i a.example.com\n\
    \x20   use_backend app if h\n\
    backend app\n\
    \x20   mode http\n\
    \x20   server s1 10.0.0.1:8080\n";

#[test]
fn base_fixture_converts_cleanly_apart_from_default_listener_warning() {
    let (_, diags) = ok(BASE);
    assert!(
        diags.iter().all(|d| d.severity == Severity::Warning),
        "{diags:#?}"
    );
}

#[test]
fn duplicate_proxy_name_is_error_at_second_declaration() {
    let src = format!("{BASE}frontend web\n    bind :9090\n    mode http\n");
    let d = fail(&src);
    assert!(has_error(&d, 9, "web"), "{d:#?}");
}

#[test]
fn http_frontend_without_host_rules_is_a_site_for_every_host() {
    let src = "frontend web\n\
               \x20   bind :8080\n\
               \x20   mode http\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(only_proxy(&cfg, "*").backends.len(), 1);
}

#[test]
fn backend_mode_mismatch_is_error() {
    let src = BASE.replace("backend app\n    mode http", "backend app\n    mode tcp");
    let d = fail(&src);
    assert!(has_error(&d, 5, "режим"), "{d:#?}");
}

#[test]
fn use_backend_to_missing_backend_is_error() {
    let src = BASE.replace("use_backend app if h", "use_backend nope if h");
    let d = fail(&src);
    assert!(has_error(&d, 5, "nope"), "{d:#?}");
}

#[test]
fn same_host_with_other_rules_in_two_frontends_is_error() {
    let src = format!(
        "{BASE}frontend other\n\
         \x20   bind :443 ssl crt /etc/ssl/a.pem\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   acl p path_beg /api\n\
         \x20   use_backend app if h p\n"
    );
    let d = fail(&src);
    assert!(has_error(&d, 14, "a.example.com"), "{d:#?}");
}

#[test]
fn a_host_name_that_cannot_be_a_site_is_a_condition() {
    let src = BASE.replace("hdr(host) -i a.example.com", "hdr(host) -i a_b.example.com");
    let (cfg, _) = ok(&src);
    assert_eq!(hosts(&cfg), ["*"]);
    assert!(cfg.sites[0].routes[0].matcher.cond.is_some() && cfg.sites[0].acls[0].body.text.contains("a_b.example.com"));
}

#[test]
fn ssl_servers_become_tls_backends_with_their_verify_settings() {
    let src = BASE.replace(
        "server s1 10.0.0.1:8080",
        "server s1 10.0.0.1:8443 ssl verify none sni str(app.internal)",
    );
    let (cfg, d) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert!(p.backends[0].tls);
    assert!(!p.backend_tls.verify);
    assert_eq!(p.backend_tls.sni, Some(uniproxy_config::model::Sni::Name("app.internal".into())));
    assert!(has_warning(&d, 8, "verify none"), "{d:#?}");

    let src = BASE.replace(
        "server s1 10.0.0.1:8080",
        "server s1 10.0.0.1:8443 ssl crt /etc/client.pem",
    );
    let (cfg, _) = ok(&src);
    let t = only_proxy(&cfg, "a.example.com").backend_tls;
    assert_eq!((t.verify, t.cert, t.key), (true, Some("/etc/client.pem".into()), Some("/etc/client.pem".into())));
}

#[test]
fn server_maxconn_and_timeout_queue_carry_over() {
    let src = BASE.replace(
        "server s1 10.0.0.1:8080",
        "server s1 10.0.0.1:8080 maxconn 50",
    );
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.backends[0].max_connections, Some(50));
    assert_eq!(
        p.timeouts.queue, p.timeouts.connect,
        "timeout queue defaults to timeout connect"
    );
}

#[test]
fn unsupported_section_is_error_and_its_body_is_skipped() {
    let src = format!("{BASE}program watcher\n    command /bin/watcher\n    frobnicate\n");
    let d = fail(&src);
    assert!(has_error(&d, 9, "program"), "{d:#?}");
    assert!(
        !d.iter().any(|x| x.line == 10 || x.line == 11),
        "тело секции не разбирается: {d:#?}"
    );
}

#[test]
fn preprocessor_directive_is_error() {
    let src = format!(".if defined(X)\n{BASE}.endif\n");
    let d = fail(&src);
    assert!(has_error(&d, 1, "препроцессор"), "{d:#?}");
}

#[test]
fn directive_outside_section_is_error() {
    let d = fail("mode http\n");
    assert!(has_error(&d, 1, "вне секции"), "{d:#?}");
}

#[test]
fn unknown_bind_option_is_error() {
    let src = BASE.replace("bind :8080", "bind :8080 frob");
    let d = fail(&src);
    assert!(has_error(&d, 2, "frob"), "{d:#?}");
}

#[test]
fn dynamic_header_value_is_verbatim_rule() {
    let src = BASE.replace(
        "    server s1",
        "    http-request set-header X-Ip %[src]\n    server s1",
    );
    let (cfg, _) = ok(&src);
    assert!(cfg.sites.iter().any(|s| s.routes.iter().any(|r| {
        r.http_request
            .iter()
            .any(|x| x.text == "set-header X-Ip %[src]")
    })));
}

#[test]
fn option_forwardfor_writes_no_rule_and_warns_about_trusted_proxies() {
    let src = BASE.replace("    server s1", "    option forwardfor\n    server s1");
    let (cfg, d) = ok(&src);
    assert!(has_warning(&d, 8, "trusted_proxies"), "{d:#?}");
    assert!(texts(&site(&cfg, "a.example.com").routes[0].http_request).iter().all(|t| !t.contains("x-forwarded-for")));
}

fn texts(v: &[uniproxy_config::model::RuleText]) -> Vec<&str> {
    v.iter().map(|r| r.text.as_str()).collect()
}

#[test]
fn a_port_without_a_bind_stays_closed() {
    let (cfg, d) = ok(BASE);
    assert_eq!(cfg.listen.https, None);
    assert!(!has_warning(&d, 0, "443"), "{d:#?}");
}

#[test]
fn errors_are_sorted_by_line() {
    let src = BASE.replace("    server s1", "    frob1\n    frob2\n    server s1");
    let d = fail(&src);
    let lines: Vec<usize> = d
        .iter()
        .filter(|x| x.severity == Severity::Error)
        .map(|x| x.line)
        .collect();
    let mut sorted = lines.clone();
    sorted.sort();
    assert_eq!(lines, sorted);
    assert!(lines.contains(&8) && lines.contains(&9));
}

#[test]
fn balance_uri_in_http_backend_with_an_unknown_modifier_is_error() {
    let src = BASE.replace("    server s1", "    balance uri half\n    server s1");
    let d = fail(&src);
    assert!(has_error(&d, 8, "uri"), "{d:#?}");
}

#[test]
fn set_header_forwarded_stays_a_rule_and_needs_no_warning() {
    // A rule that writes the header makes UniProxy leave its own value out, as HAProxy does.
    let src = BASE.replace(
        "    server s1",
        "    http-request set-header X-Forwarded-Proto https\n    server s1",
    );
    let (cfg, d) = ok(&src);
    assert!(d.is_empty(), "{d:#?}");
    assert_eq!(texts(&site(&cfg, "a.example.com").routes[0].http_request), ["set-header X-Forwarded-Proto https"]);
}

#[test]
fn two_listeners_on_same_port_conflict_is_error_with_names() {
    let src = "frontend pg_a\n\
               \x20   bind :5432\n\
               \x20   mode tcp\n\
               \x20   default_backend db\n\
               frontend pg_b\n\
               \x20   bind 10.0.0.1:5432\n\
               \x20   mode tcp\n\
               \x20   default_backend db\n\
               backend db\n\
               \x20   mode tcp\n\
               \x20   server d1 10.0.1.1:5432\n";
    let d = fail(src);
    assert!(
        d.iter()
            .any(|x| x.severity == Severity::Error && x.message.contains("конфликтуют")),
        "{d:#?}"
    );
}

#[test]
fn log_profile_section_without_a_log_line_that_uses_it_converts() {
    let src = format!("{BASE}log-profile keylog\n    on any format \"x\"\n");
    let (_, d) = ok(&src);
    assert!(!d.iter().any(|x| x.message.contains("\"on\"")), "{d:#?}");
}

#[test]
fn server_verify_none_consumes_its_argument_once() {
    let src = BASE.replace(
        "server s1 10.0.0.1:8080",
        "server s1 10.0.0.1:8443 ssl verify none",
    );
    let (_, d) = ok(&src);
    assert!(!d.iter().any(|x| x.message.contains("\"none\"")), "{d:#?}");
}
