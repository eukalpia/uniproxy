//! Persistence and retries: cookie, persist, force/ignore-persist, use-server, retry-on,
//! redispatch, fullconn, minconn and the pool. Each directive is either mapped or an error.
use crate::common;
use common::*;
use std::time::Duration;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

fn app(backend: &str, servers: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind :8080\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   acl is_admin hdr(x-admin) -m found\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         {backend}{servers}"
    )
}

const TWO: &str = "    server s1 10.0.0.1:8080\n    server s2 10.0.0.2:8080\n";

#[test]
fn cookie_insert_with_flags_and_lifetimes_is_carried() {
    let src = app("    cookie SRV insert indirect nocache maxidle 30m maxlife 8h\n", TWO);
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    let c = p.cookie.expect("cookie");
    assert_eq!(c.name, "SRV");
    assert_eq!(c.mode, CookieMode::Insert);
    assert!(c.indirect && c.nocache);
    assert_eq!(c.maxidle, Some(Duration::from_secs(1800)));
    assert_eq!(c.maxlife, Some(Duration::from_secs(8 * 3600)));
}

#[test]
fn cookie_rewrite_and_prefix_modes_map() {
    for (kw, mode) in [("rewrite", CookieMode::Rewrite), ("prefix", CookieMode::Prefix)] {
        let src = app(&format!("    cookie SRV {kw}\n"), TWO);
        let (cfg, _) = ok(&src);
        assert_eq!(only_proxy(&cfg, "a.example.com").cookie.expect("cookie").mode, mode);
    }
}

#[test]
fn cookie_domain_secure_httponly_preserve_map() {
    let src = app("    cookie SRV insert preserve httponly secure domain example.com\n", TWO);
    let (cfg, _) = ok(&src);
    let c = only_proxy(&cfg, "a.example.com").cookie.expect("cookie");
    assert!(c.preserve && c.httponly && c.secure);
    assert_eq!(c.domains, ["example.com"]);
}

#[test]
fn server_cookie_value_goes_to_the_backend() {
    let src = app("    cookie SRV insert\n", "    server s1 10.0.0.1:8080 cookie one\n    server s2 10.0.0.2:8080 cookie two\n");
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.backends[0].cookie, ServerCookie::Named("one".into()));
    assert_eq!(p.backends[1].cookie, ServerCookie::Named("two".into()));
}

/// HAProxy's server without `cookie` has no cookie in a backend with one: `off` keeps that when the
/// configuration is written out, and a dynamic cookie keeps the derived id.
#[test]
fn servers_from_a_service_record_go_with_cookies_of_the_backend() {
    let (cfg, _) = ok(&app("    cookie SRV insert\n", "    server s1 10.0.0.1:8080 cookie one\n    server-template web 3 _http._tcp.app.example.com check\n"));
    let backends = &only_proxy(&cfg, "a.example.com").backends;
    assert_eq!((&backends[0].cookie, &backends[1].cookie), (&ServerCookie::Named("one".into()), &ServerCookie::Off));
}

#[test]
fn a_server_without_a_cookie_is_off_unless_the_cookies_are_dynamic() {
    let (cfg, _) = ok(&app("    cookie SRV insert
", "    server s1 10.0.0.1:8080 cookie one
    server s2 10.0.0.2:8080
"));
    assert_eq!(only_proxy(&cfg, "a.example.com").backends[1].cookie, ServerCookie::Off);
    let dynamic = app("    cookie SRV rewrite dynamic
    dynamic-cookie-key secret
", TWO);
    let (cfg, _) = ok(&dynamic);
    assert_eq!(only_proxy(&cfg, "a.example.com").backends[0].cookie, ServerCookie::Derived);
    let yaml = conv(&app("    cookie SRV insert
", "    server s1 10.0.0.1:8080 cookie one
    server s2 10.0.0.2:8080
")).yaml.expect("yaml");
    assert!(yaml.contains("cookie: off"), "{yaml}");
}

#[test]
fn dynamic_cookie_with_key_maps_both_fields() {
    let src = app("    cookie SRV rewrite dynamic\n    dynamic-cookie-key secret\n", TWO);
    let (cfg, _) = ok(&src);
    let c = only_proxy(&cfg, "a.example.com").cookie.expect("cookie");
    assert_eq!(c.dynamic_cookie_key.as_deref(), Some("secret"));
}

#[test]
fn dynamic_cookie_without_key_is_error_on_its_line() {
    let d = fail(&app("    cookie SRV insert dynamic\n", TWO));
    assert!(has_error(&d, 9, "dynamic-cookie-key"), "{d:#?}");
}

#[test]
fn cookie_name_with_bad_characters_is_refused() {
    let d = fail(&app("    cookie \"S R V\" insert\n", TWO));
    assert!(has_error(&d, 9, "имя"), "{d:#?}");
}

#[test]
fn a_cookie_in_a_tcp_backend_does_nothing_as_in_haproxy() {
    let src = "frontend t\n    bind :5000\n    mode tcp\n    default_backend b\nbackend b\n    mode tcp\n    cookie SRV insert\n    server s1 10.0.0.1:5000\n";
    let (cfg, diags) = ok(src);
    assert_eq!(cfg.tcp.len(), 1);
    assert!(diags.iter().any(|d| d.line == 7 && d.message.contains("cookie")), "{diags:#?}");
}

#[test]
fn option_persist_maps_to_persist_flag() {
    let (cfg, _) = ok(&app("    option persist\n", TWO));
    assert!(only_proxy(&cfg, "a.example.com").persist);
}

#[test]
fn force_and_ignore_persist_keep_acl_names() {
    let src = app("    force-persist if is_admin\n    ignore-persist unless is_admin\n", TWO);
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.force_persist, ["if is_admin"]);
    assert_eq!(p.ignore_persist, ["unless is_admin"]);
}

#[test]
fn persistence_conditions_are_whole_conditions() {
    let src = app("    force-persist if { src 10.0.0.0/8 } || is_admin\n    use-server s1 unless !is_admin { path_beg /x }\n", TWO);
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.force_persist, ["if { src 10.0.0.0/8 } || is_admin"]);
    assert_eq!(p.use_server[0].cond.as_deref(), Some("unless !is_admin { path_beg /x }"));
}

#[test]
fn a_persistence_condition_that_does_not_compile_is_an_error_on_its_line() {
    let d = fail(&app("    force-persist if no_such_acl\n", TWO));
    assert!(has_error(&d, 9, "no_such_acl"), "{d:#?}");
    let d = fail(&app("    ignore-persist\n", TWO));
    assert!(has_error(&d, 9, "ignore-persist"), "{d:#?}");
}

#[test]
fn a_passive_cookie_becomes_rewrite_with_a_warning() {
    let (cfg, diags) = ok(&app("    cookie SRV\n", TWO));
    assert_eq!(only_proxy(&cfg, "a.example.com").cookie.expect("cookie").mode, CookieMode::Rewrite);
    assert!(diags.iter().any(|d| d.line == 9 && d.message.contains("rewrite")), "{diags:#?}");
}

#[test]
fn use_server_names_the_server_and_keeps_its_condition() {
    let src = app("    use-server s2 if is_admin\n", TWO);
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.use_server, [UseServer { server: "s2".into(), cond: Some("if is_admin".into()) }]);
    assert_eq!(p.backends[1].name.as_deref(), Some("s2"));
    assert_eq!(p.backends[0].name, None, "имя ставится только у серверов, на которые ссылаются");
    assert!(cfg.sites[0].acls.iter().any(|a| a.name == "is_admin"), "ACL условия скопирован на сайт");
}

#[test]
fn use_server_unknown_server_is_error() {
    let d = fail(&app("    use-server nope if is_admin\n", TWO));
    assert!(has_error(&d, 9, "nope"), "{d:#?}");
}

#[test]
fn retries_and_retry_on_map() {
    let src = app("    retries 5\n    retry-on conn-failure 503 empty-response\n", TWO);
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.retries, 5);
    assert!(p.retry_on.conn_failure && p.retry_on.empty_response);
    assert_eq!(p.retry_on.statuses, [503]);
}

#[test]
fn retries_out_of_range_is_error() {
    let d = fail(&app("    retries 11\n", TWO));
    assert!(has_error(&d, 9, "retries"), "{d:#?}");
}

#[test]
fn retry_on_unknown_status_is_error() {
    let d = fail(&app("    retry-on 418\n", TWO));
    assert!(has_error(&d, 9, "418"), "{d:#?}");
}

#[test]
fn retry_on_junk_response_is_accepted_with_warning() {
    let src = app("    retry-on junk-response\n", TWO);
    let (_, diags) = ok(&src);
    assert!(diags.iter().any(|d| d.severity == Severity::Warning && d.line == 9), "{diags:#?}");
}

#[test]
fn option_redispatch_default_and_interval() {
    let (cfg, _) = ok(&app("    option redispatch\n", TWO));
    assert_eq!(only_proxy(&cfg, "a.example.com").redispatch, Some(-1));
    let (cfg, _) = ok(&app("    option redispatch 2\n", TWO));
    assert_eq!(only_proxy(&cfg, "a.example.com").redispatch, Some(2));
    let (cfg, _) = ok(&app("    option redispatch 0\n", TWO));
    assert_eq!(only_proxy(&cfg, "a.example.com").redispatch, None);
}

#[test]
fn allbackups_and_prefer_last_server_map() {
    let (cfg, _) = ok(&app("    option allbackups\n    option prefer-last-server\n", TWO));
    let p = only_proxy(&cfg, "a.example.com");
    assert!(p.allbackups && p.prefer_last_server);
}

/// Without the option the mode decides, as in HAProxy.
#[test]
fn abortonclose_maps_with_its_default_and_its_negation() {
    for (option, http, tcp) in [("", true, false), ("    option abortonclose\n", true, true), ("    no option abortonclose\n", false, false)] {
        let (cfg, _) = ok(&app(option, TWO));
        assert_eq!(only_proxy(&cfg, "a.example.com").abort_on_close, http, "{option}");
        let (cfg, _) = ok(&format!("defaults\n    mode tcp\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\n{option}listen db\n    bind :5432\n    server s1 10.0.0.1:5432\n"));
        assert_eq!(cfg.tcp[0].pool.abort_on_close, tcp, "{option}");
    }
}

#[test]
fn fullconn_with_minconn_maps_both() {
    let src = app("    fullconn 100\n", "    server s1 10.0.0.1:8080 maxconn 50 minconn 10\n    server s2 10.0.0.2:8080 maxconn 50\n");
    let (cfg, _) = ok(&src);
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.fullconn, Some(100));
    assert_eq!(p.backends[0].minconn, Some(10));
    assert_eq!(p.backends[1].minconn, None);
}

#[test]
fn minconn_without_fullconn_is_kept_and_the_automatic_fullconn_applies() {
    let src = app("", "    server s1 10.0.0.1:8080 maxconn 50 minconn 10\n");
    let (cfg, diags) = ok(&src);
    assert_eq!(only_proxy(&cfg, "a.example.com").backends[0].minconn, Some(10));
    assert!(!diags.iter().any(|d| d.message.contains("fullconn")), "{diags:#?}");
}

#[test]
fn pool_settings_are_uniform_across_servers() {
    let servers = "    server s1 10.0.0.1:8080 pool-max-conn 4 pool-purge-delay 10s\n    server s2 10.0.0.2:8080 pool-max-conn 4 pool-purge-delay 10s\n";
    let (cfg, _) = ok(&app("", servers));
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.pool_max_conn, Some(4));
    assert_eq!(p.pool_purge_delay, Some(Duration::from_secs(10)));
}

#[test]
fn pool_max_conn_minus_one_means_no_limit() {
    let (cfg, _) = ok(&app("", "    server s1 10.0.0.1:8080 pool-max-conn -1\n"));
    assert_eq!(only_proxy(&cfg, "a.example.com").pool_max_conn, None);
}

/// `http-reuse never` is stronger than what a server says.
#[test]
fn pool_settings_that_differ_stay_with_their_servers() {
    let servers = "    server s1 10.0.0.1:8080 pool-max-conn 4 pool-purge-delay 2s\n    server s2 10.0.0.2:8080 pool-max-conn -1\n    server s3 10.0.0.3:8080 pool-max-conn 0\n";
    let (cfg, _) = ok(&app("", servers));
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!((p.pool_max_conn, p.pool_purge_delay), (None, None));
    let of: Vec<_> = p.backends.iter().map(|b| (b.pool_max_conn, b.pool_purge_delay)).collect();
    assert_eq!(of, [(Some(Some(4)), Some(Duration::from_secs(2))), (Some(None), None), (Some(Some(0)), None)]);
    let (cfg, _) = ok(&app("", "    server s1 10.0.0.1:8080 pool-purge-delay 0\n"));
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!((p.pool_max_conn, p.pool_purge_delay), (Some(0), None), "0 keeps none");
    let (cfg, _) = ok(&app("    http-reuse never\n", servers));
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.pool_max_conn, Some(0));
    assert!(p.backends.iter().all(|b| b.pool_max_conn.is_none()));
}

#[test]
fn option_persist_in_tcp_is_kept_for_the_pins_of_the_listener() {
    let src = "frontend t\n    bind :5000\n    mode tcp\n    default_backend b\nbackend b\n    mode tcp\n    option persist\n    server s1 10.0.0.1:5000\n";
    let (cfg, diags) = ok(src);
    assert!(cfg.tcp[0].pool.persist, "{diags:#?}");
    assert!(!diags.iter().any(|d| d.message.contains("persist")), "{diags:#?}");
}

#[test]
fn minconn_without_a_higher_maxconn_is_the_limit_of_the_server() {
    let src = app("", "    server s1 10.0.0.1:8080 minconn 10\n    server s2 10.0.0.2:8080 maxconn 5 minconn 8\n");
    let (cfg, d) = ok(&src);
    assert!(!d.iter().any(|x| x.message.contains("minconn")), "{d:#?}");
    let p = only_proxy(&cfg, "a.example.com");
    let limits: Vec<_> = p.backends.iter().map(|b| (b.max_connections, b.minconn)).collect();
    assert_eq!(limits, [(Some(10), None), (Some(8), None)]);
}

#[test]
fn several_cookie_domains_postonly_and_attr_map() {
    let src = app("    cookie SRV insert postonly domain a.example.com domain b.example.com attr SameSite=Lax\n", TWO);
    let (cfg, _) = ok(&src);
    let c = only_proxy(&cfg, "a.example.com").cookie.expect("cookie");
    assert!(c.postonly);
    assert_eq!(c.domains, ["a.example.com", "b.example.com"]);
    assert_eq!(c.attrs, ["SameSite=Lax"]);
}

#[test]
fn a_cookie_attr_with_a_semicolon_is_an_error_with_its_line() {
    let src = app("    cookie SRV insert attr \"a;b\"\n", TWO);
    let d = fail(&src);
    assert!(d.iter().any(|x| x.message.contains("attr")), "{d:#?}");
}

#[test]
fn use_server_with_a_format_gives_every_server_its_name() {
    let (cfg, _) = ok(&app("    use-server %[req.hdr(x-server)] if is_admin\n", TWO));
    let p = only_proxy(&cfg, "a.example.com");
    assert_eq!(p.use_server, [UseServer { server: "%[req.hdr(x-server)]".into(), cond: Some("if is_admin".into()) }]);
    assert_eq!(p.backends.iter().map(|b| b.name.as_deref()).collect::<Vec<_>>(), [Some("s1"), Some("s2")]);
}
