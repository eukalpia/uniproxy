//! Regression tests ensuring rules, ACLs, TLS settings, and access controls in `haproxy.cfg`
//! are never silently dropped, bypassed, or weakened during import.

use crate::common::*;
use uniproxy_config::model::{Action, PathMatch};

#[test]
fn https_only_and_http_only_sites_are_isolated_when_both_listeners_exist() {
    let src = "frontend http_pub\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   use_backend pub if { hdr(host) -i public.example.com }\n\
               frontend https_admin\n\
               \x20   mode http\n\
               \x20   bind :443 ssl crt /etc/ssl/admin.pem\n\
               \x20   tcp-request connection reject unless { src 10.0.0.0/8 }\n\
               \x20   use_backend admin if { hdr(host) -i admin.example.com }\n\
               backend pub\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8081\n\
               backend admin\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8082\n";
    let (cfg, diags) = ok(src);
    let admin = site(&cfg, "admin.example.com");
    assert_eq!(
        admin.http_request.first().map(|r| r.text.as_str()),
        Some("deny unless { ssl_fc }"),
        "HTTPS-only site must not be served over plaintext HTTP: {admin:?}"
    );
    let public = site(&cfg, "public.example.com");
    assert_eq!(
        public.http_request.first().map(|r| r.text.as_str()),
        Some("deny if { ssl_fc }"),
        "HTTP-only site must not be served over HTTPS: {public:?}"
    );
    assert!(diags.iter().any(|d| d.message.contains("deny unless { ssl_fc }")), "{diags:#?}");
    assert!(diags.iter().any(|d| d.message.contains("deny if { ssl_fc }")), "{diags:#?}");
}

#[test]
fn wildcard_host_rules_are_preserved_on_exact_and_narrower_sites() {
    let src = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   acl is_corp hdr_end(host) -i .example.com\n\
               \x20   acl is_admin hdr(host) -i admin.example.com\n\
               \x20   use_backend denied if is_corp !{ src 10.0.0.0/8 }\n\
               \x20   use_backend admin_bk if is_admin\n\
               \x20   default_backend pub_bk\n\
               backend denied\n\
               \x20   mode http\n\
               \x20   http-request deny\n\
               \x20   server s1 127.0.0.1:8080\n\
               backend admin_bk\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8081\n\
               backend pub_bk\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8082\n";
    let (cfg, diags) = ok(src);
    let admin = site(&cfg, "admin.example.com");
    assert!(
        admin.routes.len() >= 3,
        "exact site must keep the wildcard security route ahead of admin_bk: {:#?}",
        admin.routes
    );
    assert_eq!(
        admin.routes[0].matcher.cond.as_ref().map(|c| c.text.as_str()),
        Some("if !{ src 10.0.0.0/8 }"),
        "wildcard security route must come first on admin.example.com"
    );
    assert!(
        diags.iter().any(|d| d.message.contains("hdr_end")),
        "hdr_end one-label wildcard approximation must warn: {diags:#?}"
    );
}

#[test]
fn quic_bind_refuses_client_auth_and_mismatched_strict_sni() {
    let src = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :443 ssl crt /etc/ssl/a.pem\n\
               \x20   bind quic4@:443 ssl crt /etc/ssl/a.pem verify required ca-file /etc/ssl/ca.pem\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 4, "verify"), "{d:#?}");

    let strict_mismatch = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :443 ssl crt /etc/ssl/a.pem\n\
               \x20   bind quic4@:443 ssl crt /etc/ssl/a.pem strict-sni\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let d = fail(strict_mismatch);
    assert!(has_error(&d, 4, "strict-sni"), "{d:#?}");
}

#[test]
fn own_table_does_not_corrupt_literal_acl_patterns_or_paths() {
    let src = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   stick-table type ip size 100k expire 30s store http_req_rate(10s)\n\
               \x20   acl block_internal path_beg /table_cnt\n\
               \x20   http-request deny if block_internal\n\
               \x20   http-request deny if { path /admin/in_table }\n\
               \x20   http-request deny if { src_http_req_rate gt 10 }\n\
               \x20   http-request set-header X-Note \"table_cnt %[table_cnt]\"\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "*");
    let block = s.acls.iter().find(|a| a.name == "block_internal").expect("acl");
    assert_eq!(block.body.text, "path_beg /table_cnt");
    let rules: Vec<&str> = s.http_request.iter().map(|r| r.text.as_str()).collect();
    assert!(rules.contains(&"deny if { path /admin/in_table }"), "{rules:?}");
    assert!(rules.contains(&"deny if { src_http_req_rate(web) gt 10 }"), "{rules:?}");
    assert!(
        rules.iter().any(|r| r.contains("table_cnt %[table_cnt(web)]")),
        "only %[...] must be rewritten, not literal text: {rules:?}"
    );
}

#[test]
fn ssl_fc_sni_is_not_weakened_to_http_host_routing() {
    let src = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   bind :443 ssl crt /etc/ssl/site.pem\n\
               \x20   use_backend admin if { ssl_fc_sni admin.example.com }\n\
               \x20   default_backend public\n\
               backend admin\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:9000\n\
               backend public\n\
               \x20   mode http\n\
               \x20   server s2 127.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(hosts(&cfg), ["*"], "ssl_fc_sni must stay an SNI condition, not a Host site");
    let s = site(&cfg, "*");
    assert_eq!(
        s.routes[0].matcher.cond.as_ref().map(|c| c.text.as_str()),
        Some("if { ssl_fc_sni admin.example.com }")
    );
}

#[test]
fn explicit_dash_m_and_wildcard_merge_and_product_overflow_and_redirect_warnings_work() {
    // Explicit -m str on path_beg must match exact `/`, not `/*`.
    let explicit_m = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   use_backend root_only if { path_beg -m str / }\n\
               \x20   default_backend app\n\
               backend root_only\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:9000\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s2 127.0.0.1:8080\n";
    let (cfg, _) = ok(explicit_m);
    assert_eq!(site(&cfg, "*").routes[0].matcher.path, PathMatch::Exact("/".into()));

    // Compatible wildcard + exact host in one AND branch must keep the exact host, not drop it.
    let compat = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   acl corp hdr_end(host) -i .example.com\n\
               \x20   acl admin hdr(host) -i admin.example.com\n\
               \x20   acl legacy hdr(host) -i legacy.example.com\n\
               \x20   use_backend admin_be if corp admin || legacy\n\
               \x20   default_backend pub_be\n\
               backend admin_be\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:9000\n\
               backend pub_be\n\
               \x20   mode http\n\
               \x20   server s2 127.0.0.1:8080\n";
    let (cfg, _) = ok(compat);
    assert!(hosts(&cfg).iter().any(|h| h == "admin.example.com"), "{:?}", hosts(&cfg));

    // Native http-request redirect with path_beg must preserve the segment-boundary warning.
    let redir = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   http-request redirect location https://blocked.example.com/ if { path_beg /admin }\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (cfg, diags) = ok(redir);
    assert!(matches!(site(&cfg, "*").routes[0].action, Action::Redirect(_)));
    assert!(has_warning(&diags, 4, "/apix"), "redirect path_beg warning must not be swallowed: {diags:#?}");

    // Oversized Cartesian product must error instead of silently truncating alternatives.
    let mut vals = String::new();
    for i in 0..100 {
        vals.push_str(&format!(" v{i}"));
    }
    let big = format!(
        "frontend web\n\
         \x20   mode http\n\
         \x20   bind :80\n\
         \x20   acl hosts hdr(host) h1.test h2.test h3.test h4.test h5.test h6.test h7.test h8.test h9.test h10.test h11.test h12.test\n\
         \x20   acl vals hdr(X-Tag){vals}\n\
         \x20   acl target hdr(host) h12.test\n\
         \x20   use_backend special if hosts vals target\n\
         \x20   default_backend pub\n\
         backend special\n\
         \x20   mode http\n\
         \x20   server s1 127.0.0.1:9000\n\
         backend pub\n\
         \x20   mode http\n\
         \x20   server s2 127.0.0.1:8080\n"
    );
    let d = fail(&big);
    assert!(has_error(&d, 7, "256"), "{d:#?}");
}

#[test]
fn fcgi_tab_separated_condition_is_not_dropped() {
    let src = "fcgi-app php\n\
               \x20   docroot /var/www\n\
               \x20   acl is_internal src 10.0.0.0/8\n\
               \x20   pass-header X-Admin-Secret if\tis_internal\n\
               \x20   set-param REMOTE_USER admin if\tis_internal\n\
               frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   default_backend php_be\n\
               backend php_be\n\
               \x20   mode http\n\
               \x20   use-fcgi-app php\n\
               \x20   server s1 127.0.0.1:9000 proto fcgi\n";
    let (cfg, _) = ok(src);
    let app = &cfg.fastcgi_apps[0].app;
    assert_eq!(app.pass_header[0].cond.as_deref(), Some("if is_internal"));
    assert_eq!(app.set_param[0].cond.as_deref(), Some("if is_internal"));
}

#[test]
fn lift_does_not_hoist_headers_read_by_server_lines_or_multi_space_auth() {
    let src = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   http-request del-header X-Tenant\n\
               \x20   http-request set-header X-Backend-SNI trusted.internal\n\
               \x20   http-request del-header Authorization\n\
               \x20   http-request  auth realm Admin\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:443 ssl sni req.hdr(X-Backend-SNI) pool-conn-name req.hdr(X-Tenant)\n";
    let (cfg, _) = ok(src);
    let s = site(&cfg, "*");
    let reqs: Vec<&str> = s.http_request.iter().map(|r| r.text.as_str()).collect();
    assert!(reqs.contains(&"del-header X-Tenant"), "{reqs:?}");
    assert!(reqs.contains(&"set-header X-Backend-SNI trusted.internal"), "{reqs:?}");
    assert!(reqs.contains(&"del-header Authorization"), "{reqs:?}");
    assert!(s.routes[0].headers.remove.is_empty(), "{:?}", s.routes[0].headers);
    assert!(s.routes[0].headers.set.is_empty(), "{:?}", s.routes[0].headers);
}

#[test]
fn defaults_with_missing_or_cyclic_parent_is_an_error() {
    let missing = "defaults secure\n\
               \x20   mode http\n\
               \x20   http-request deny if { path_beg /admin }\n\
               defaults web from secure_typo\n\
               \x20   timeout connect 5s\n\
               frontend f from web\n\
               \x20   bind :80\n\
               \x20   default_backend app\n\
               backend app from web\n\
               \x20   server s1 127.0.0.1:8080\n";
    let d = fail(missing);
    assert!(has_error(&d, 4, "secure_typo"), "{d:#?}");

    let cyclic = "defaults a from b\n\
               \x20   mode http\n\
               defaults b from a\n\
               \x20   mode http\n\
               frontend f from a\n\
               \x20   bind :80\n\
               \x20   default_backend app\n\
               backend app from a\n\
               \x20   server s1 127.0.0.1:8080\n";
    let d = fail(cyclic);
    assert!(d.iter().any(|x| x.severity == uniproxy_import::Severity::Error), "{d:#?}");
}

#[test]
fn tcp_mode_refuses_http_rules_options_cache_and_quic_initial() {
    let tcp_back = "frontend f\n\
               \x20   mode tcp\n\
               \x20   bind :9000\n\
               \x20   default_backend b\n\
               backend b\n\
               \x20   mode tcp\n\
               \x20   http-request deny if { src 10.0.0.1 }\n\
               \x20   server s1 127.0.0.1:9001\n";
    let d = fail(tcp_back);
    assert!(has_error(&d, 7, "TCP"), "{d:#?}");

    let tcp_front = "frontend f\n\
               \x20   mode tcp\n\
               \x20   bind :9000\n\
               \x20   http-after-response set-header X-Sec 1\n\
               \x20   http-restrict-req-hdr-names reject\n\
               \x20   quic-initial reject\n\
               \x20   default_backend b\n\
               backend b\n\
               \x20   mode tcp\n\
               \x20   server s1 127.0.0.1:9001\n";
    let d = fail(tcp_front);
    assert!(has_error(&d, 4, "TCP"), "{d:#?}");
    assert!(has_error(&d, 5, "TCP"), "{d:#?}");
    assert!(has_error(&d, 6, "TCP"), "{d:#?}");
}

#[test]
fn tcp_defaults_tab_content_listen_dedup_and_backend_acls_are_safe() {
    // Tab after `content` in `tcp-response content\t...` must not silently drop the rule.
    let tab_resp = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   tcp-response content\treject if { src 1.2.3.4 }\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (cfg, _) = ok(tab_resp);
    let r: Vec<&str> = site(&cfg, "*").routes[0].http_response.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(r, ["reject if { src 1.2.3.4 }"]);

    // HTTP `listen` inheriting `tcp-response content` from `defaults` keeps it in http_response.
    let listen_resp = "defaults\n\
               \x20   mode http\n\
               \x20   tcp-response content reject if { status 500 }\n\
               listen web\n\
               \x20   bind :80\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (cfg, _) = ok(listen_resp);
    let r: Vec<&str> = site(&cfg, "*").routes[0].http_response.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(r, ["reject if { status 500 }"]);

    // Cross-defaults TCP backend inheriting `tcp-request content` keeps the rule.
    let cross_def = "defaults d_front\n\
               \x20   mode tcp\n\
               defaults d_back\n\
               \x20   mode tcp\n\
               \x20   tcp-request content reject if { src 1.2.3.4 }\n\
               frontend f from d_front\n\
               \x20   bind :9000\n\
               \x20   default_backend b\n\
               backend b from d_back\n\
               \x20   server s1 127.0.0.1:9001\n";
    let (cfg, _) = ok(cross_def);
    let reqs: Vec<&str> = cfg.tcp[0].tcp_request.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(reqs, ["content reject if { src 1.2.3.4 }"]);

    // TCP `listen` must not duplicate its `tcp-request content` rules twice.
    let tcp_listen = "listen svc\n\
               \x20   mode tcp\n\
               \x20   bind :9000\n\
               \x20   tcp-request content reject if { src 1.2.3.4 }\n\
               \x20   server s1 127.0.0.1:9001\n";
    let (cfg, _) = ok(tcp_listen);
    let reqs: Vec<&str> = cfg.tcp[0].tcp_request.iter().map(|r| r.text.as_str()).collect();
    assert_eq!(reqs.len(), 1, "listen tcp-request content duplicated: {reqs:?}");

    // TCP frontend + backend defining the same ACL name differently must error, not silently hijack.
    let acl_clash = "frontend fe_tcp\n\
               \x20   mode tcp\n\
               \x20   bind :9000\n\
               \x20   acl trusted src 10.0.0.0/8\n\
               \x20   tcp-request connection accept if trusted\n\
               \x20   default_backend be_tcp\n\
               backend be_tcp\n\
               \x20   mode tcp\n\
               \x20   acl trusted src 192.168.1.5\n\
               \x20   tcp-request content reject unless trusted\n\
               \x20   server s1 127.0.0.1:9001\n";
    let d = fail(acl_clash);
    assert!(d.iter().any(|x| x.message.contains("acl trusted")), "{d:#?}");
}

#[test]
fn bind_alpn_strict_sni_unix_maxconn_and_ticket_keys_isolation_are_enforced() {
    // `no-alpn` and `alpn h2` on an HTTPS bind must not silently enable the default ALPN.
    for (opt, names) in [("no-alpn", vec![]), ("alpn h2", vec!["h2".to_owned()])] {
        let src = format!(
            "frontend web\n\
             \x20   mode http\n\
             \x20   bind :443 ssl crt /etc/ssl/a.pem {opt}\n\
             \x20   default_backend app\n\
             backend app\n\
             \x20   mode http\n\
             \x20   server s1 127.0.0.1:8080\n"
        );
        assert_eq!(ok(&src).0.listen.https_opts.alpn, Some(names), "{opt}");
    }

    // Second SSL bind of same frontend with different strict-sni must error.
    let strict_dup = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :443 ssl crt /etc/ssl/a.pem\n\
               \x20   bind :443 ssl crt /etc/ssl/a.pem strict-sni\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let d = fail(strict_dup);
    assert!(has_error(&d, 4, "strict-sni"), "{d:#?}");

    // Unix socket bind preserves `maxconn`.
    let unix = "frontend internal\n\
               \x20   mode http\n\
               \x20   bind /run/app.sock mode 0600 maxconn 100\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (cfg, _) = ok(unix);
    assert_eq!(cfg.listen.http_opts.max_connections, Some(100));

    // HTTP `tls-ticket-keys` must not silently leak into a TCP TLS listener without one.
    let tickets = "frontend https_web\n\
               \x20   mode http\n\
               \x20   bind :443 ssl crt /etc/ssl/web.pem tls-ticket-keys /etc/ssl/web-tickets.key\n\
               \x20   default_backend web_be\n\
               backend web_be\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n\
               frontend tcp_tls\n\
               \x20   mode tcp\n\
               \x20   bind :8443 ssl crt /etc/ssl/tcp.pem\n\
               \x20   default_backend tcp_be\n\
               backend tcp_be\n\
               \x20   mode tcp\n\
               \x20   server s2 127.0.0.1:9090\n";
    let d = fail(tickets);
    assert!(d.iter().any(|x| x.message.contains("ticket_keys") || x.message.contains("tls-ticket-keys")), "{d:#?}");
}

#[test]
fn check_ssl_and_named_healthcheck_and_cipher_exclusions_do_not_downgrade_tls() {
    // Server with `check-ssl verify required ca-file` next to `ssl verify none` must NOT get verify: false!
    let mixed = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   option httpchk GET /health\n\
               \x20   server s1 10.0.0.1:443 ssl verify none\n\
               \x20   server s2 10.0.0.2:80 check port 8443 check-ssl verify required ca-file /etc/ca.pem check-sni health.internal\n";
    let (cfg, _) = ok(mixed);
    let p = only_proxy(&cfg, "*");
    let s2_tls = p.backends[1].own_tls.as_deref().unwrap_or(&p.backend_tls);
    assert!(s2_tls.verify, "s2 health check TLS must keep verify: true");
    assert_eq!(s2_tls.ca.as_deref(), Some(std::path::Path::new("/etc/ca.pem")));

    // Named healthcheck with `connect ssl` + server `no-check-ssl` must error, not silently downgrade.
    let named_hc = "healthcheck tls_probe\n\
               \x20   type httpchk\n\
               \x20   http-check connect ssl port 8443 sni health.internal\n\
               \x20   http-check send meth GET uri /health\n\
               frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:80 check no-check-ssl healthcheck tls_probe\n";
    let d = fail(named_hc);
    assert!(has_error(&d, 11, "ssl"), "{d:#?}");

    // `!SHA256` is about the MAC, which suites with GCM and ChaCha20 do not have: OpenSSL keeps them, and
    // so does the importer. `ECDH` is a name for all of them.
    for (list, left) in [("HIGH:!SHA256:!SHA384", 6), ("ECDH+AESGCM:DH+AESGCM:!aNULL:!MD5", 4), ("HIGH:!AESGCM", 2)] {
        let ciphers = format!(
            "global\n\
             \x20   ssl-default-bind-ciphers {list}\n\
             frontend web\n\
             \x20   mode http\n\
             \x20   bind :443 ssl crt /etc/ssl/a.pem\n\
             \x20   default_backend app\n\
             backend app\n\
             \x20   mode http\n\
             \x20   server s1 127.0.0.1:8080\n"
        );
        let (cfg, _) = ok(&ciphers);
        let suites = &cfg.tls.policy.cipher_suites;
        assert_eq!(suites.iter().filter(|s| s.starts_with("TLS_ECDHE_")).count(), left, "{list}: {suites:?}");
    }
}

#[test]
fn checkcache_cookie_source_proxy_v2_dns_timeouts_bandwidth_and_overrides_are_preserved() {
    // `option checkcache` in frontend must reach the route.
    let cc = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   option checkcache\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:80\n";
    let (cfg, _) = ok(cc);
    assert!(only_proxy(&cfg, "*").checkcache);

    // Bare numbers in `cookie maxidle` / `maxlife` are seconds, and overriding `defaults` clears `dynamic`.
    let ck = "defaults\n\
               \x20   mode http\n\
               \x20   cookie SRV insert dynamic\n\
               \x20   dynamic-cookie-key supersecret\n\
               frontend web\n\
               \x20   bind :80\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   cookie SRV insert httponly secure maxidle 300 maxlife 3600\n\
               \x20   server s1 10.0.0.1:80 cookie s1\n\
               \x20   server s2 10.0.0.2:80\n";
    let (cfg, _) = ok(ck);
    let p = only_proxy(&cfg, "*");
    let c = p.cookie.as_ref().expect("cookie");
    assert_eq!(c.maxidle, Some(std::time::Duration::from_secs(300)));
    assert_eq!(c.maxlife, Some(std::time::Duration::from_secs(3600)));
    assert!(c.dynamic_cookie_key.is_none(), "overridden cookie without dynamic must clear dynamic key");

    // Server `source` overriding `default-server source ... usesrc ... interface ...` clears both.
    let src_ovr = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   default-server source 0.0.0.0 usesrc clientip interface eth0\n\
               \x20   server s1 10.0.0.1:80 source 10.0.0.5\n";
    let (cfg, _) = ok(src_ovr);
    let sock = &only_proxy(&cfg, "*").server_socket;
    assert!(sock.transparent.is_none(), "{sock:?}");
    assert!(sock.interface.is_none(), "{sock:?}");

    // `no-send-proxy-v2-ssl` clears inherited SSL sub-TLVs from `default-server`.
    let pv2 = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   default-server send-proxy-v2-ssl-cn\n\
               \x20   server s1 10.0.0.1:80 no-send-proxy-v2-ssl send-proxy-v2\n";
    let (cfg, _) = ok(pv2);
    let b = &only_proxy(&cfg, "*").backends[0];
    assert!(b.proxy_v2.as_ref().is_none_or(|p| !p.tls && !p.tls_cn), "{:?}", b.proxy_v2);

    // `resolve-net` without `resolvers` still emits DNS zone with `networks`.
    let rnet = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 app.internal:8080 resolve-net 10.0.0.0/8 resolve-prefer ipv4\n";
    let (cfg, _) = ok(rnet);
    assert_eq!(cfg.dns.zones.len(), 1);
    assert_eq!(cfg.dns.zones[0].0, "app.internal");
    assert_eq!(cfg.dns.zones[0].1.networks.len(), 1);

    // `tcp-request content do-resolve` emits its `resolvers` section.
    let tcp_dr = "resolvers mydns\n\
               \x20   nameserver ns1 1.1.1.1:53\n\
               frontend fe\n\
               \x20   mode tcp\n\
               \x20   bind :9000\n\
               \x20   tcp-request content do-resolve(txn.ip,mydns) str(example.com)\n\
               \x20   default_backend be\n\
               backend be\n\
               \x20   mode tcp\n\
               \x20   server s1 app.internal:9001 resolvers mydns\n";
    let (cfg, _) = ok(tcp_dr);
    assert!(cfg.resolvers.iter().any(|(n, _)| n == "mydns"), "{:?}", cfg.resolvers);

    // `timeout client-hs` in `mode tcp` is preserved in `limits.handshake_timeout`.
    let tcp_hs = "frontend tls_tcp\n\
               \x20   mode tcp\n\
               \x20   bind :8443 ssl crt /etc/ssl/a.pem\n\
               \x20   timeout client-hs 3s\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode tcp\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(tcp_hs);
    assert_eq!(cfg.limits.handshake_timeout, Some(std::time::Duration::from_secs(3)));

    // `tcp-response content set-bandwidth-limit` rewrites colliding filter names.
    let bw = "frontend fe_fast\n\
               \x20   mode tcp\n\
               \x20   bind :9001\n\
               \x20   filter bwlim-out lim default-limit 100m default-period 1s\n\
               \x20   tcp-response content set-bandwidth-limit lim\n\
               \x20   default_backend be_a\n\
               frontend fe_slow\n\
               \x20   mode tcp\n\
               \x20   bind :9002\n\
               \x20   filter bwlim-out lim default-limit 10k default-period 1s\n\
               \x20   tcp-response content set-bandwidth-limit lim\n\
               \x20   default_backend be_b\n\
               backend be_a\n\
               \x20   mode tcp\n\
               \x20   server s1 127.0.0.1:8081\n\
               backend be_b\n\
               \x20   mode tcp\n\
               \x20   server s1 127.0.0.1:8082\n";
    let (cfg, _) = ok(bw);
    assert_eq!(cfg.tcp[1].tcp_response[0].text, "content set-bandwidth-limit fe_slow-lim");

    // `force-be-switch` with missing userlist must fail validation at import time.
    let bad_fbs = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   force-be-switch if { http_auth(no_such_list) }\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:80\n";
    let d = fail(bad_fbs);
    assert!(has_error(&d, 4, "no_such_list"), "{d:#?}");
}

#[test]
fn bases_certstore_peers_acme_errorpages_and_logging_gaps_are_closed() {
    // `ca-base` applies to `ca-verify-file` and leaves `@system-ca` untouched (keeping warning!).
    let ca_src = "global\n\
               \x20   ca-base /etc/ssl/ca\n\
               frontend web\n\
               \x20   mode http\n\
               \x20   bind :443 ssl crt /etc/ssl/a.pem verify required ca-file client.pem ca-verify-file chain.pem\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (cfg, _) = ok(ca_src);
    let auth = site(&cfg, "*").client_auth.as_ref().expect("client_auth");
    assert_eq!(auth.ca, std::path::PathBuf::from("/etc/ssl/ca/client.pem"));
    assert_eq!(auth.ca_verify.as_deref(), Some(std::path::Path::new("/etc/ssl/ca/chain.pem")));

    let sys_ca = "global\n\
               \x20   ca-base /etc/ssl/ca\n\
               frontend web\n\
               \x20   mode http\n\
               \x20   bind :443 ssl crt /etc/ssl/a.pem verify required ca-file @system-ca\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (cfg, diags) = ok(sys_ca);
    let auth = site(&cfg, "*").client_auth.as_ref().expect("client_auth");
    assert_eq!(auth.ca, std::path::PathBuf::from("@system-ca"));
    assert!(has_warning(&diags, 5, "@system-ca"), "{diags:#?}");

    // `crt-store` inherits global `crt-base`, and `peers` applies `crt-base` and `ca-base`.
    let cs = "global\n\
               \x20   crt-base /etc/ssl/certs\n\
               \x20   ca-base /etc/ssl/ca\n\
               \x20   localpeer n1\n\
               crt-store s\n\
               \x20   load crt site.pem alias site\n\
               peers cluster\n\
               \x20   bind 10.0.0.1:10000 ssl crt peer.pem ca-file peers-ca.pem verify required\n\
               \x20   peer n1\n\
               \x20   peer n2 10.0.0.2:10000\n\
               frontend web\n\
               \x20   mode http\n\
               \x20   bind :443 ssl crt @s/site\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (cfg, _) = ok(cs);
    assert!(matches!(
        &site(&cfg, "*").tls,
        uniproxy_config::model::TlsMode::Manual { cert, .. } if cert == std::path::Path::new("/etc/ssl/certs/site.pem")
    ));
    let ptls = cfg.peers[0].tls.as_ref().expect("peers tls");
    assert_eq!(ptls.cert, std::path::PathBuf::from("/etc/ssl/certs/peer.pem"));
    assert_eq!(ptls.ca, std::path::PathBuf::from("/etc/ssl/ca/peers-ca.pem"));

    // `acme` repeated `challenge` overrides cleanly (`http-01` clears earlier `dns-01`).
    let acme_ovr = "acme le\n\
               \x20   directory https://acme-v02.api.letsencrypt.org/directory\n\
               \x20   challenge dns-01\n\
               \x20   challenge http-01\n\
               frontend web\n\
               \x20   mode http\n\
               \x20   bind :443 ssl crt /etc/ssl/a.pem\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (cfg, _) = ok(acme_ovr);
    assert_eq!(cfg.tls.acme_challenge, uniproxy_config::model::AcmeChallengeType::Http01);

    // `http-error status 403 default-errorfiles` with extra payload args must error.
    let bad_err = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   http-error status 403 default-errorfiles content-type text/plain string Denied\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let d = fail(bad_err);
    assert!(has_error(&d, 4, "default-errorfiles"), "{d:#?}");

    // `no option httplog` clears inherited format from `defaults`.
    let no_log = "defaults\n\
               \x20   option httplog\n\
               frontend tcp_fe\n\
               \x20   mode tcp\n\
               \x20   bind :9000\n\
               \x20   no option httplog\n\
               \x20   log /dev/log local0\n\
               \x20   default_backend tcp_be\n\
               backend tcp_be\n\
               \x20   mode tcp\n\
               \x20   server s1 127.0.0.1:9001\n";
    let (cfg, _) = ok(no_log);
    assert_ne!(cfg.log.format, uniproxy_config::model::LogFormat::Haproxy("httplog".into()));
}

#[test]
fn crt_list_notes_options_compression_and_overrides_are_guarded() {
    // `crt-list` parser notes (dropped unknown cipher names) and `ca-base` on TCP `crt-list` are reported.
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("import-secgaps-crtlist-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("list.txt"),
        "/etc/a.pem [ciphers TLS_RSA_WITH_RC4_128_SHA:ECDHE-RSA-AES128-GCM-SHA256 ca-file rel-ca.pem verify required] a.test\n",
    )
    .unwrap();
    let tcp_list = "global\n\
               \x20   ca-base /etc/ssl/ca\n\
               frontend pg\n\
               \x20   mode tcp\n\
               \x20   bind :5432 ssl crt-list list.txt\n\
               \x20   default_backend db\n\
               backend db\n\
               \x20   mode tcp\n\
               \x20   server s1 127.0.0.1:5432\n";
    let c = uniproxy_import::convert(tcp_list, "haproxy.cfg", Some(&dir));
    assert!(has_warning(&c.diagnostics, 5, "crt-list"), "{:#?}", c.diagnostics);
    assert!(has_error(&c.diagnostics, 5, "ca-base"), "{:#?}", c.diagnostics);
    let _ = std::fs::remove_dir_all(&dir);

    // `ssl-load-extra-del-ext` + explicit `key /etc/a.pem.key` must keep the key as an explicit pair.
    let del_ext = "global\n\
               \x20   ssl-load-extra-del-ext\n\
               crt-store s\n\
               \x20   load crt /etc/a.pem key /etc/a.pem.key alias a\n\
               frontend web\n\
               \x20   mode http\n\
               \x20   bind :443 ssl crt @s/a\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (cfg, _) = ok(del_ext);
    assert_eq!(
        site(&cfg, "*").tls,
        uniproxy_config::model::TlsMode::Manual {
            cert: "/etc/a.pem".into(),
            key: "/etc/a.pem.key".into(),
        }
    );

    // `option http-buffer-request`, `no option forwardfor`, backend `log to` all emit warnings;
    // `persist rdp-cookie` in a frontend and `http-send-name-header` with extra args error.
    let warns = "loggers audit\n\
               \x20   log 127.0.0.1:514 local0\n\
               frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   option http-buffer-request\n\
               \x20   no option forwardfor\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   log to audit\n\
               \x20   server s1 127.0.0.1:8080\n";
    let (_, d) = ok(warns);
    assert!(has_warning(&d, 6, "http-buffer-request"), "{d:#?}");
    assert!(has_warning(&d, 7, "forwardfor"), "{d:#?}");
    assert!(has_warning(&d, 11, "журнал бэкенда"), "{d:#?}");

    let bad_snh = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   http-send-name-header X-Srv extra\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 127.0.0.1:8080\n";
    assert!(has_error(&fail(bad_snh), 4, "http-send-name-header"));

    let bad_rdp = "frontend fe\n\
               \x20   mode tcp\n\
               \x20   bind :3389\n\
               \x20   persist rdp-cookie\n\
               \x20   default_backend be\n\
               backend be\n\
               \x20   mode tcp\n\
               \x20   server s1 127.0.0.1:3389\n";
    assert!(has_error(&fail(bad_rdp), 4, "frontend"));

    // Backend disabling compression (`compression algo identity`) while site compresses must error.
    let breach = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   compression algo gzip\n\
               \x20   use_backend secret if { path_beg /secret }\n\
               \x20   default_backend pub\n\
               backend secret\n\
               \x20   mode http\n\
               \x20   compression algo identity\n\
               \x20   server s1 127.0.0.1:8081\n\
               backend pub\n\
               \x20   mode http\n\
               \x20   server s2 127.0.0.1:8082\n";
    assert!(has_error(&fail(breach), 9, "по-разному"));

    // Backend `decompression mode-res` applying site-wide to another non-declaring backend warns.
    let dec = "frontend web\n\
               \x20   mode http\n\
               \x20   bind :80\n\
               \x20   use_backend a if { path_beg /a }\n\
               \x20   default_backend b\n\
               backend a\n\
               \x20   mode http\n\
               \x20   decompression mode-res auto\n\
               \x20   decompression algo-res gzip\n\
               \x20   server s1 127.0.0.1:8081\n\
               backend b\n\
               \x20   mode http\n\
               \x20   server s2 127.0.0.1:8082\n";
    let (_, d) = ok(dec);
    assert!(has_warning(&d, 8, "ко всем маршрутам сайта"), "{d:#?}");

    // `maxconn 0` and `http-reuse safe` clear inherited `default-server maxconn` and `defaults http-reuse never`.
    let ovr = "defaults\n\
               \x20   mode http\n\
               \x20   http-reuse never\n\
               frontend web\n\
               \x20   bind :80\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   http-reuse safe\n\
               \x20   default-server maxconn 50\n\
               \x20   server s1 127.0.0.1:8080 maxconn 0\n";
    let (cfg, _) = ok(ovr);
    let p = only_proxy(&cfg, "*");
    assert_eq!(p.pool_max_conn, None);
    assert_eq!(p.backends[0].max_connections, None);
}
