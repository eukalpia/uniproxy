//! Ошибки и предупреждения: строка HAProxy-конфига указана точно, опасные вещи — ошибки.

mod common;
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
fn invalid_host_name_is_error() {
    let src = BASE.replace("hdr(host) -i a.example.com", "hdr(host) -i a_b.example.com");
    let d = fail(&src);
    assert!(has_error(&d, 4, "a_b.example.com"), "{d:#?}");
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
    assert_eq!(p.backend_tls.sni.as_deref(), Some("app.internal"));
    assert!(has_warning(&d, 8, "verify none"), "{d:#?}");

    let src = BASE.replace(
        "server s1 10.0.0.1:8080",
        "server s1 10.0.0.1:8443 ssl crt /etc/client.pem",
    );
    let d = fail(&src);
    assert!(has_error(&d, 8, "crt"), "{d:#?}");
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
fn cookie_persistence_is_error() {
    let src = BASE.replace("    server s1", "    cookie SRV insert\n    server s1");
    let d = fail(&src);
    assert!(has_error(&d, 8, "cookie"), "{d:#?}");
}

#[test]
fn unsupported_section_is_error_and_its_body_is_skipped() {
    let src = format!("{BASE}peers mypeers\n    peer a 10.0.0.9:1024\n    frobnicate\n");
    let d = fail(&src);
    assert!(has_error(&d, 9, "peers"), "{d:#?}");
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
fn bind_verify_option_is_error_because_client_auth_is_not_supported() {
    let src = BASE.replace(
        "bind :8080",
        "bind :8443 ssl crt /etc/ssl/a.pem ca-file /etc/ssl/ca.pem verify required",
    );
    let d = fail(&src);
    assert!(has_error(&d, 2, "ca-file"), "{d:#?}");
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
fn option_forwardfor_is_warning_not_error() {
    let src = BASE.replace("    server s1", "    option forwardfor\n    server s1");
    let (_, d) = ok(&src);
    assert!(has_warning(&d, 8, "X-Forwarded-For"), "{d:#?}");
}

#[test]
fn default_listener_that_is_unused_is_warning() {
    let (cfg, d) = ok(BASE);
    assert_eq!(
        cfg.listen.https.clone(),
        uniproxy_config::model::Address::Any { port: 443 }
    );
    assert!(has_warning(&d, 0, "443"), "{d:#?}");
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
fn balance_uri_in_http_backend_with_modifier_is_error() {
    let src = BASE.replace("    server s1", "    balance uri whole\n    server s1");
    let d = fail(&src);
    assert!(has_error(&d, 8, "uri"), "{d:#?}");
}

#[test]
fn set_header_forwarded_is_warning_because_proxy_sets_it_itself() {
    let src = BASE.replace(
        "    server s1",
        "    http-request set-header X-Forwarded-Proto https\n    server s1",
    );
    let (_, d) = ok(&src);
    assert!(has_warning(&d, 8, "X-Forwarded-Proto"), "{d:#?}");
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
fn log_profile_section_is_unsupported_not_an_unknown_directive() {
    let src = format!("{BASE}log-profile keylog\n    on any format \"x\"\n");
    let d = fail(&src);
    assert!(has_error(&d, 9, "log-profile"), "{d:#?}");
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
