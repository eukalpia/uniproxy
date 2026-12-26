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
fn congestion_control_and_signatures_map() {
    let (cfg, _) = ok(&web(":8080 cc bbr tcp-md5sig secret"));
    let o = &cfg.listen.http_opts;
    assert_eq!((o.congestion_control.as_deref(), &o.tcp_md5), (Some("bbr"), &Some(Secret("secret".into()))));
}

#[test]
fn clients_can_be_asked_for_signs_of_life() {
    let of = |src: &str| ok(src).0.listen.http_opts.idle_ping;
    assert_eq!(of(&web(":8080 idle-ping 30s")), Some(std::time::Duration::from_secs(30)));
    assert_eq!(of(&web("/run/web.sock idle-ping 500")), Some(std::time::Duration::from_millis(500)));
    assert_eq!(of(&web(":8080 idle-ping 0")), None);
    // There is nothing of the kind in TCP, and HAProxy says nothing about it.
    let (config, diags) = ok("listen db\n    bind :5432 idle-ping 30s\n    mode tcp\n    server s1 10.0.0.1:5432\n");
    assert_eq!(config.tcp[0].listen_opts.idle_ping, None);
    assert!(diags.iter().any(|d| d.message.contains("idle-ping")), "{diags:?}");
}

#[test]
fn the_first_packet_is_saved_as_tcp_ss_says() {
    let saved = |n: u8| ok(&web(&format!(":8080 tcp-ss {n}"))).0.listen.http_opts.save_syn;
    assert_eq!([saved(0), saved(1), saved(2)], [None, Some(SaveSyn::Ip), Some(SaveSyn::Ethernet)]);
}

#[test]
fn v6only_maps_for_an_ipv6_bind() {
    let (cfg, _) = ok(&web("[::]:8080 v6only"));
    assert!(cfg.listen.http_opts.v6only);
}

#[test]
fn accept_proxy_on_http_bind_maps_to_proxy_protocol() {
    let (cfg, _) = ok(&web(":8080 accept-proxy"));
    assert!(cfg.listen.http_opts.proxy_protocol.is_on());
}

/// `backlog` of a frontend is the listen backlog of its binds that have none of their own.
#[test]
fn frontend_backlog_applies_to_the_binds_without_their_own() {
    let src = web(":8080").replace("    mode http\n", "    mode http\n    backlog 300\n");
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.listen.http_opts.backlog, Some(300));
    let own = web(":8080 backlog 64").replace("    mode http\n", "    mode http\n    backlog 300\n");
    assert_eq!(ok(&own).0.listen.http_opts.backlog, Some(64));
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
    assert_eq!(cfg.tls.policy.min_version, TlsVersion::Tls13);
}

#[test]
fn ssl_min_ver_tls12_is_the_default_and_not_an_error() {
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem ssl-min-ver TLSv1.2"));
    assert_eq!(cfg.tls.policy.min_version, TlsVersion::Tls12);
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
    assert_eq!(auth, ClientAuth { ca: PathBuf::from("/etc/ssl/ca.pem"), required: true, crl: None, ca_names: true, ca_verify: None, ignored: Default::default() });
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
fn crl_file_is_the_revocation_list_of_client_auth() {
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem verify required ca-file /etc/ssl/ca.pem crl-file /etc/ssl/crl.pem"));
    assert_eq!(site(&cfg, "a.example.com").client_auth.clone().expect("client_auth").crl, Some("/etc/ssl/crl.pem".into()));
}

/// The names are in the files: no certificate has to be issued, so nothing has to listen on HTTP.
#[test]
fn a_frontend_with_https_only_takes_its_certificates_from_a_set_or_a_list() {
    for crt in ["crt /etc/ssl/", "crt-list /etc/ssl/list.txt", "crt /etc/ssl/a.pem crt-list /etc/ssl/list.txt"] {
        let (cfg, _) = ok(&web(&format!(":8443 ssl {crt}")));
        assert!(cfg.listen.http.is_none() && cfg.listen.https.is_some(), "{crt}");
    }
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
    assert!(l.accept_proxy.is_on());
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
    assert_eq!((cfg.tls.policy.min_version, cfg.tls.policy.max_version), (TlsVersion::Tls12, TlsVersion::Tls12));
}

#[test]
fn no_tlsv13_and_no_tlsv12_narrow_the_listener_and_both_is_an_error() {
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem no-tlsv13"));
    assert_eq!((cfg.tls.policy.min_version, cfg.tls.policy.max_version), (TlsVersion::Tls12, TlsVersion::Tls12));
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem no-tlsv12"));
    assert_eq!((cfg.tls.policy.min_version, cfg.tls.policy.max_version), (TlsVersion::Tls13, TlsVersion::Tls13));
    let d = fail(&web(":8443 ssl crt /etc/ssl/a.pem no-tlsv12 no-tlsv13"));
    assert!(has_error(&d, 2, "ни одной версии"), "{d:#?}");
}

#[test]
fn no_tlsv12_and_no_tlsv13_narrow_a_tcp_listener_too() {
    let mail = |bind: &str| {
        format!(
            "frontend mail\n\
             \x20   bind {bind}\n\
             \x20   mode tcp\n\
             \x20   default_backend mx\n\
             backend mx\n\
             \x20   mode tcp\n\
             \x20   server m1 10.0.0.5:25\n"
        )
    };
    let (cfg, _) = ok(&mail(":465 ssl crt /etc/ssl/a.pem no-tlsv12"));
    let tls = cfg.tcp[0].tls.as_ref().expect("a TLS listener");
    assert_eq!((tls.policy.min_version, tls.policy.max_version), (TlsVersion::Tls13, TlsVersion::Tls13));
    let (cfg, _) = ok(&mail(":465 ssl crt /etc/ssl/a.pem no-tlsv13"));
    let tls = cfg.tcp[0].tls.as_ref().expect("a TLS listener");
    assert_eq!((tls.policy.min_version, tls.policy.max_version), (TlsVersion::Tls12, TlsVersion::Tls12));
    let d = fail(&mail(":465 ssl crt /etc/ssl/a.pem no-tlsv12 no-tlsv13"));
    assert!(has_error(&d, 2, "ни одной версии"), "{d:#?}");
}

#[test]
fn no_tls_tickets_turns_tickets_off_and_the_old_versions_are_accepted_silently() {
    let (cfg, d) = ok(&web(":8443 ssl crt /etc/ssl/a.pem no-tls-tickets no-sslv3 no-tlsv10 no-tlsv11"));
    assert!(!cfg.tls.policy.tickets);
    assert!(!d.iter().any(|x| x.severity == Severity::Error), "{d:#?}");
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem"));
    assert!(cfg.tls.policy.tickets, "tickets are on by default");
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
    assert!(has_error(&d, 3, "отличаются от bind на строке 2"), "{d:#?}");
    let d = fail(&web(":8080 ssl-max-ver TLSv1.2"));
    assert!(d.iter().any(|x| x.message.contains("без ssl")), "{d:#?}");
}

#[test]
fn strict_sni_on_an_https_bind_is_accepted_and_on_a_plain_bind_refused() {
    let (cfg, _) = ok(&web(":8443 ssl crt /etc/ssl/a.pem strict-sni"));
    assert_eq!(cfg.tls.default_cert, None);
    let d = fail(&web(":8080 strict-sni"));
    assert!(d.iter().any(|x| x.message.contains("strict-sni без ssl")), "{d:#?}");
}

#[test]
fn npn_and_ecdhe_on_a_bind_are_refused() {
    for word in ["npn h2", "ecdhe prime256v1"] {
        let d = fail(&web(&format!(":8443 ssl crt /etc/ssl/a.pem {word}")));
        assert!(d.iter().any(|x| x.message.contains(word.split(' ').next().unwrap())), "{word}: {d:#?}");
    }
}

fn listens(bind: &str) -> String {
    ok(&web(bind)).0.listen.http.expect("an address").to_string()
}

/// configuration.txt 11.1.
#[test]
fn every_form_of_an_ip_address_is_known() {
    for (bind, ours) in [
        ("*:8080", ":8080"),
        ("ipv4@:8080", "0.0.0.0:8080"),
        ("ipv4@*:8080", "0.0.0.0:8080"),
        ("ipv6@:8080", "[::]:8080"),
        (":::8080", "[::]:8080"),
        ("tcp4@192.0.2.1:8080", "192.0.2.1:8080"),
        ("2001:db8::1:8080", "[2001:db8::1]:8080"),
        ("ipv6@[2001:db8::1]:8080", "[2001:db8::1]:8080"),
    ] {
        assert_eq!(listens(bind), ours, "{bind}");
    }
    for (bind, why) in [("fd@3", "семейство fd@"), ("ipv4@[::1]:80", "не адрес IPv4")] {
        let d = fail(&web(bind));
        assert!(has_error(&d, 2, why), "{bind}: {d:#?}");
    }
}

#[test]
fn a_unix_bind_has_the_rights_of_its_line() {
    let (cfg, d) = ok(&web("/run/up.sock mode 600 user www group 33 backlog 64 accept-proxy"));
    assert_eq!(cfg.listen.http.as_ref().unwrap().to_string(), "unix:/run/up.sock");
    let o = &cfg.listen.http_opts;
    assert_eq!((o.mode, o.user.as_deref(), o.group.as_deref()), (Some(0o600), Some("www"), Some("33")));
    assert_eq!((o.backlog, o.proxy_protocol.is_on()), (Some(64), true));
    assert!(!d.iter().any(|d| d.message.contains("опущены")), "{d:#?}");
    assert_eq!(listens("unix@/run/up.sock"), "unix:/run/up.sock");
    assert_eq!(listens("abns@up"), "abns:up");
}

#[test]
fn options_of_other_sockets_are_left_out_with_a_warning() {
    let (cfg, d) = ok(&web("/run/up.sock tfo mss 1400"));
    assert_eq!(cfg.listen.http_opts, ListenOptions { names: ListenerNames { id: 1, ..Default::default() }, ..Default::default() });
    assert!(d.iter().any(|d| d.severity == Severity::Warning && d.message.contains("опущены")), "{d:#?}");
    let (cfg, _) = ok(&web(":8080 mode 600"));
    assert_eq!(cfg.listen.http_opts.mode, None);
}

#[test]
fn unix_bind_completes_the_unix_sockets_only() {
    let global = "global\n    unix-bind prefix /srv/jail mode 666 user www gid 33\n";
    let (cfg, _) = ok(&(global.to_string() + &web("/run/up.sock mode 600")));
    let o = &cfg.listen.http_opts;
    assert_eq!(cfg.listen.http.as_ref().unwrap().to_string(), "unix:/srv/jail/run/up.sock");
    assert_eq!((o.mode, o.user.as_deref(), o.group.as_deref()), (Some(0o600), Some("www"), Some("33")));
    let (cfg, d) = ok(&(global.to_string() + &web(":8080")));
    assert_eq!(cfg.listen.http_opts, ListenOptions { names: ListenerNames { id: 1, ..Default::default() }, ..Default::default() });
    assert!(!d.iter().any(|d| d.message.contains("опущены")), "{d:#?}");
    for (line, why) in [("mode 9", "mode"), ("prefix", "без значения"), ("colour red", "неизвестный параметр")] {
        let d = fail(&(format!("global\n    unix-bind {line}\n") + &web(":8080")));
        assert!(has_error(&d, 2, why), "{line}: {d:#?}");
    }
}

#[test]
fn servers_may_be_unix_sockets() {
    let servers = |addr: &str| web(":8080").replace("10.0.0.1:8080", addr);
    for (addr, ours) in [("/run/app.sock", "unix:/run/app.sock"), ("unix@/run/app.sock", "unix:/run/app.sock"), ("abnsz@app", "abnsz:app")] {
        let (cfg, _) = ok(&servers(addr));
        let Action::Proxy(p) = &cfg.sites[0].routes[0].action else { panic!("{addr}") };
        assert_eq!(p.backends[0].addr.to_string(), ours);
    }
    for (addr, why) in [("unix@app.sock", "абсолютный путь"), ("ipv4@app:80", "dns.prefer"), ("10.0.0.1", "нет порта")] {
        let d = fail(&servers(addr));
        assert!(has_error(&d, 8, why), "{addr}: {d:#?}");
    }
}

#[test]
fn no_ca_names_turns_off_the_names_of_the_request() {
    let src = web(":8443 ssl crt /etc/ssl/a.pem verify required ca-file /etc/ssl/ca.pem no-ca-names");
    let (cfg, _) = ok(&src);
    let auth = site(&cfg, "a.example.com").client_auth.clone().expect("client_auth");
    assert!(!auth.ca_names, "{auth:?}");
}

#[test]
fn a_unix_bind_keeps_its_protocol_and_its_names() {
    let (cfg, d) = ok(&web("/run/up.sock proto h2 id 7 name up label Up guid-prefix up"));
    let o = &cfg.listen.http_opts;
    assert_eq!((o.proto, o.names.id), (Some(uniproxy_config::model::HttpProto::H2), 7));
    assert_eq!((o.names.name.as_deref(), o.names.label.as_deref()), (Some("up"), Some("Up")));
    assert_eq!(o.names.guid.as_ref().map(|g| g.value.as_str()), Some("up-0"));
    assert!(!d.iter().any(|d| d.message.contains("опущены")), "{d:#?}");
}
