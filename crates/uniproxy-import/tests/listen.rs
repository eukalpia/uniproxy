//! Bind parameters: socket options, accept-proxy, ssl-min-ver and client certificates.
//! HTTP socket options must match across binds; a TCP listener has its own.
use crate::common;
use common::*;
use std::path::PathBuf;
use std::time::Duration;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

fn web(bind: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind {bind}\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

#[test]
fn http_socket_options_map_to_listen_http() {
    let (cfg, _) = ok(&web(":8080 backlog 512 defer-accept tfo mss 1400 interface eth0 v4v6"));
    let o = &cfg.listen.http_opts;
    assert_eq!(o.backlog, Some(512));
    assert!(o.defer_accept && o.tfo && o.v4v6);
    assert_eq!(o.mss, Some(1400));
    assert_eq!(o.interface.as_deref(), Some("eth0"));
}

#[test]
fn transparent_and_tcp_user_timeout_map() {
    let (cfg, _) = ok(&web(":8080 transparent tcp-ut 30s"));
    assert!(cfg.listen.http_opts.transparent);
    assert_eq!(cfg.listen.http_opts.tcp_user_timeout, Some(Duration::from_secs(30)));
}

#[test]
fn v6only_maps_for_an_ipv6_bind() {
    let (cfg, _) = ok(&web("[::]:8080 v6only"));
    assert!(cfg.listen.http_opts.v6only);
}

#[test]
fn accept_proxy_on_http_bind_maps_to_proxy_protocol() {
    let (cfg, _) = ok(&web(":8080 accept-proxy"));
    assert!(cfg.listen.http_opts.proxy_protocol);
}

#[test]
fn bad_backlog_is_error() {
    let d = fail(&web(":8080 backlog 0"));
    assert!(has_error(&d, 2, "backlog"), "{d:#?}");
}

#[test]
fn https_socket_options_map_to_listen_https() {
    let src = web(":8080").replace("    bind :8080", "    bind :8080\n    bind :8443 ssl crt /etc/ssl/a.pem backlog 64");
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.listen.https_opts.backlog, Some(64));
}

#[test]
fn two_http_binds_with_different_socket_options_are_error() {
    let src = "frontend web\n\
               \x20   bind :8080 backlog 512\n\
               \x20   bind :8081 backlog 64\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 3, "параметры сокета"), "{d:#?}");
}

#[test]
fn ssl_min_ver_tls13_sets_global_minimum() {
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem ssl-min-ver TLSv1.3"));
    assert_eq!(cfg.tls.min_version, TlsVersion::Tls13);
}

#[test]
fn ssl_min_ver_tls12_is_the_default_and_not_an_error() {
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem ssl-min-ver TLSv1.2"));
    assert_eq!(cfg.tls.min_version, TlsVersion::Tls12);
}

#[test]
fn ssl_min_ver_below_tls12_is_error() {
    let d = fail(&web(":8443 ssl crt /etc/ssl/a.pem ssl-min-ver TLSv1.0"));
    assert!(has_error(&d, 2, "TLS ниже 1.2"), "{d:#?}");
}

#[test]
fn verify_required_maps_to_client_auth_of_the_site() {
    let src = web(":8443 ssl crt /etc/ssl/a.pem verify required ca-file /etc/ssl/ca.pem");
    let (cfg, _) = ok(&src);
    let auth = site(&cfg, "a.example.com").client_auth.clone().expect("client_auth");
    assert_eq!(auth, ClientAuth { ca: PathBuf::from("/etc/ssl/ca.pem"), required: true, crl: None });
}

#[test]
fn verify_optional_means_certificate_not_required() {
    let src = web(":8443 ssl crt /etc/ssl/a.pem verify optional ca-file /etc/ssl/ca.pem");
    let (cfg, _) = ok(&src);
    assert!(!site(&cfg, "a.example.com").client_auth.clone().expect("client_auth").required);
}

#[test]
fn verify_without_ca_file_is_error() {
    let d = fail(&web(":8443 ssl crt /etc/ssl/a.pem verify required"));
    assert!(has_error(&d, 2, "ca-file"), "{d:#?}");
}

#[test]
fn ca_file_without_verify_is_warning_only() {
    let (cfg, diags) = ok(&web(":8443 ssl crt /etc/ssl/a.pem ca-file /etc/ssl/ca.pem"));
    assert!(site(&cfg, "a.example.com").client_auth.is_none());
    assert!(diags.iter().any(|d| d.severity == Severity::Warning && d.line == 2), "{diags:#?}");
}

#[test]
fn crl_file_and_crt_list_are_refused() {
    let d = fail(&web(":8443 ssl crt /etc/ssl/a.pem crl-file /etc/ssl/crl.pem"));
    assert!(has_error(&d, 2, "crl-file"), "{d:#?}");
    let d = fail(&web(":8443 ssl crt /etc/ssl/a.pem crt-list /etc/ssl/list.txt"));
    assert!(has_error(&d, 2, "crt-list"), "{d:#?}");
}

#[test]
fn tcp_bind_options_map_to_listener_socket() {
    let src = "frontend mail\n\
               \x20   bind :2525 backlog 64 defer-accept tfo accept-proxy\n\
               \x20   mode tcp\n\
               \x20   default_backend mx\n\
               backend mx\n\
               \x20   mode tcp\n\
               \x20   server m1 10.0.0.5:25\n";
    let (cfg, _) = ok(src);
    let l = &cfg.tcp[0];
    assert_eq!(l.listen_opts.backlog, Some(64));
    assert!(l.listen_opts.defer_accept && l.listen_opts.tfo);
    assert!(l.accept_proxy);
}

#[test]
fn verify_on_tcp_bind_is_error() {
    let src = "frontend mail\n\
               \x20   bind :2525 verify required ca-file /etc/ca.pem\n\
               \x20   mode tcp\n\
               \x20   default_backend mx\n\
               backend mx\n\
               \x20   mode tcp\n\
               \x20   server m1 10.0.0.5:25\n";
    let d = fail(src);
    assert!(has_error(&d, 2, "verify"), "{d:#?}");
}

#[test]
fn ssl_max_ver_tls12_sets_the_global_maximum() {
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem ssl-max-ver TLSv1.2"));
    assert_eq!((cfg.tls.min_version, cfg.tls.max_version), (TlsVersion::Tls12, TlsVersion::Tls12));
}

#[test]
fn no_tlsv13_and_no_tlsv12_narrow_the_listener_and_both_is_an_error() {
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem no-tlsv13"));
    assert_eq!((cfg.tls.min_version, cfg.tls.max_version), (TlsVersion::Tls12, TlsVersion::Tls12));
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem no-tlsv12"));
    assert_eq!((cfg.tls.min_version, cfg.tls.max_version), (TlsVersion::Tls13, TlsVersion::Tls13));
    let d = fail(&web(":8443 ssl crt /etc/ssl/a.pem no-tlsv12 no-tlsv13"));
    assert!(has_error(&d, 2, "ни одной версии"), "{d:#?}");
}

#[test]
fn no_tls_tickets_turns_tickets_off_and_the_old_versions_are_accepted_silently() {
    let (cfg, d) = ok(&web(":8443 ssl crt /etc/ssl/a.pem no-tls-tickets no-sslv3 no-tlsv10 no-tlsv11"));
    assert!(!cfg.tls.tickets);
    assert!(!d.iter().any(|x| x.severity == Severity::Error), "{d:#?}");
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem"));
    assert!(cfg.tls.tickets, "tickets are on by default");
}

#[test]
fn tls_settings_of_binds_must_agree_and_need_ssl() {
    let src = "frontend web\n\
               \x20   bind :8443 ssl crt /etc/ssl/a.pem ssl-max-ver TLSv1.2\n\
               \x20   bind :8443 ssl crt /etc/ssl/a.pem\n\
               \x20   mode http\n\
               \x20   acl h hdr(host) -i a.example.com\n\
               \x20   use_backend app if h\n\
               backend app\n\
               \x20   mode http\n\
               \x20   server s1 10.0.0.1:8080\n";
    let d = fail(src);
    assert!(has_error(&d, 3, "различаются"), "{d:#?}");
    let d = fail(&web(":8080 ssl-max-ver TLSv1.2"));
    assert!(d.iter().any(|x| x.message.contains("без ssl")), "{d:#?}");
}

#[test]
fn strict_sni_is_refused_and_no_strict_sni_is_accepted() {
    let d = fail(&web(":8443 ssl crt /etc/ssl/a.pem strict-sni"));
    assert!(d.iter().any(|x| x.message.contains("strict-sni")), "{d:#?}");
    ok(&web(":8443 ssl crt /etc/ssl/a.pem no-strict-sni"));
}

#[test]
fn npn_and_ecdhe_on_a_bind_are_refused() {
    for word in ["npn h2", "ecdhe prime256v1"] {
        let d = fail(&web(&format!(":8443 ssl crt /etc/ssl/a.pem {word}")));
        assert!(d.iter().any(|x| x.message.contains(word.split(' ').next().unwrap())), "{word}: {d:#?}");
    }
}
