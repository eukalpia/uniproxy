//! `ssl-default-bind-*` and `ssl-default-server-*` of the global section: the TLS settings of every
//! `bind ... ssl` and `server ... ssl` that says nothing of its own.
use crate::common::*;
use uniproxy_config::model::TlsVersion;

const CERT: &str = "crt /etc/a.pem";

/// An HTTPS frontend with `bind` and a plain :80 frontend for the same route, and a backend.
fn https(bind: &str) -> String {
    format!(
        "frontend web\n\
         \x20   bind {bind}\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         frontend plain\n\
         \x20   bind :80\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         \x20   server s1 10.0.0.1:8080\n"
    )
}

/// The global section with `lines`, then the HTTPS frontend.
fn with_global(lines: &[&str], bind: &str) -> String {
    let mut s = String::from("global\n");
    for l in lines {
        s.push_str("    ");
        s.push_str(l);
        s.push('\n');
    }
    s.push_str(&https(bind));
    s
}

const TLS13: [&str; 3] = ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"];

#[test]
fn ciphers_are_the_suites_of_every_tls_bind_with_the_tls13_ones_added() {
    let src = with_global(&["ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256"], &format!(":443 ssl {CERT}"));
    let (cfg, _) = ok(&src);
    let suites = &cfg.tls.policy.cipher_suites;
    assert!(suites.contains(&"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string()), "{suites:?}");
    assert!(suites.contains(&"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_string()), "{suites:?}");
    assert_eq!(suites.len(), 2 + TLS13.len(), "{suites:?}");
    for name in TLS13 {
        assert!(suites.contains(&name.to_string()), "{suites:?}");
    }
}

#[test]
fn ciphersuites_alone_keep_every_tls12_suite_and_take_the_given_tls13_ones() {
    let src = with_global(&["ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256"], &format!(":443 ssl {CERT}"));
    let (cfg, _) = ok(&src);
    let suites = &cfg.tls.policy.cipher_suites;
    assert!(suites.contains(&"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".to_string()), "{suites:?}");
    assert!(suites.contains(&"TLS_AES_128_GCM_SHA256".to_string()), "{suites:?}");
    assert!(!suites.contains(&"TLS_AES_256_GCM_SHA384".to_string()), "{suites:?}");
}

#[test]
fn a_name_rustls_lacks_is_dropped_with_a_warning_and_a_removed_name_is_taken_out() {
    let src = with_global(
        &["ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-SHA:ECDHE-RSA-AES256-GCM-SHA384:!ECDHE-RSA-AES256-GCM-SHA384"],
        &format!(":443 ssl {CERT}"),
    );
    let (cfg, d) = ok(&src);
    assert!(has_warning(&d, 2, "DHE-RSA-AES256-SHA"), "{d:#?}");
    let suites = &cfg.tls.policy.cipher_suites;
    assert!(suites.contains(&"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string()), "{suites:?}");
    assert!(!suites.contains(&"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string()), "{suites:?}");
}

#[test]
fn no_cipher_left_is_an_error_with_its_line() {
    let src = with_global(&["ssl-default-bind-ciphers DHE-RSA-AES256-SHA:DHE+AESGCM"], &format!(":443 ssl {CERT}"));
    let d = fail(&src);
    assert!(has_error(&d, 2, "ssl-default-bind-ciphers: не осталось"), "{d:#?}");
}

#[test]
fn a_name_of_tls13_names_no_suite_of_tls12() {
    let src = with_global(&["ssl-default-bind-ciphers TLS_AES_128_GCM_SHA256"], &format!(":443 ssl {CERT}"));
    let d = fail(&src);
    assert!(has_error(&d, 2, "ssl-default-bind-ciphers: не осталось"), "{d:#?}");
}

#[test]
fn curves_keep_the_known_ones_under_their_canonical_names() {
    let src = with_global(&["ssl-default-bind-curves X25519:prime256v1:secp521r1"], &format!(":443 ssl {CERT}"));
    let (cfg, d) = ok(&src);
    assert!(has_warning(&d, 2, "secp521r1"), "{d:#?}");
    assert_eq!(cfg.tls.policy.curves, ["X25519", "P-256"]);
    let d = fail(&with_global(&["ssl-default-bind-curves secp521r1"], &format!(":443 ssl {CERT}")));
    assert!(has_error(&d, 2, "ssl-default-bind-curves: не осталось"), "{d:#?}");
}

#[test]
fn no_tlsv13_in_the_defaults_caps_every_listener_at_tls12() {
    let src = with_global(&["ssl-default-bind-options no-tlsv13"], &format!(":443 ssl {CERT}"));
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tls.policy.max_version, TlsVersion::Tls12);
}

#[test]
fn a_bind_line_keeps_its_own_version_setting_over_the_default() {
    let src = with_global(&["ssl-default-bind-options ssl-min-ver TLSv1.3"], &format!(":443 ssl {CERT} ssl-min-ver TLSv1.2"));
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tls.policy.min_version, TlsVersion::Tls12);
    let src = with_global(&["ssl-default-bind-options ssl-min-ver TLSv1.3"], &format!(":443 ssl {CERT}"));
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tls.policy.min_version, TlsVersion::Tls13);
}

#[test]
fn default_bind_options_do_not_touch_a_plain_bind_without_ssl() {
    let src = with_global(&["ssl-default-bind-options no-tlsv13 no-tls-tickets"], &format!(":443 ssl {CERT}"));
    let (cfg, _) = ok(&src);
    assert!(!cfg.tls.policy.tickets);
    let plain = format!("global\n    ssl-default-bind-options no-tlsv13\n{}", http_only());
    let _ = ok(&plain);
}

fn http_only() -> String {
    "frontend plain\n    bind :80\n    mode http\n    acl h hdr(host) -i a.example.com\n    use_backend app if h\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n".to_string()
}

#[test]
fn a_force_of_sslv3_or_tls11_in_the_defaults_is_an_error_with_its_line() {
    let src = with_global(&["ssl-default-bind-options force-tlsv11"], &format!(":443 ssl {CERT}"));
    let d = fail(&src);
    assert!(has_error(&d, 2, "force-tlsv11"), "{d:#?}");
}

#[test]
fn unknown_default_bind_option_is_an_error() {
    let d = fail(&with_global(&["ssl-default-bind-options frobnicate"], &format!(":443 ssl {CERT}")));
    assert!(has_error(&d, 2, "frobnicate"), "{d:#?}");
}

#[test]
fn a_bad_sigalg_in_the_defaults_is_an_error_with_its_line() {
    let d = fail(&with_global(&["ssl-default-bind-sigalgs ECDSA+SHA512"], &format!(":443 ssl {CERT}")));
    assert!(has_error(&d, 2, "ECDSA+SHA512"), "{d:#?}");
    let d = fail(&with_global(&["ssl-default-server-client-sigalgs ed448"], &format!(":443 ssl {CERT}")));
    assert!(has_error(&d, 2, "ed448"), "{d:#?}");
}

#[test]
fn server_defaults_reach_the_route_of_the_tls_servers() {
    let src =
        "global\n\
         \x20   ssl-default-server-ciphers ECDHE-RSA-AES128-GCM-SHA256\n\
         \x20   ssl-default-server-curves X25519\n\
         \x20   ssl-default-server-options no-tlsv13\n\
         frontend web\n\
         \x20   bind :80\n\
         \x20   mode http\n\
         \x20   acl h hdr(host) -i a.example.com\n\
         \x20   use_backend app if h\n\
         backend app\n\
         \x20   mode http\n\
         \x20   server s1 10.0.0.1:8443 ssl verify none\n";
    let (cfg, _) = ok(src);
    let t = &only_proxy(&cfg, "a.example.com").backend_tls;
    assert_eq!(t.max_version, TlsVersion::Tls12);
    assert_eq!(t.curves, ["X25519"]);
    assert!(t.cipher_suites.contains(&"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string()), "{:?}", t.cipher_suites);
}

#[test]
fn server_no_tls_tickets_turns_resumption_off_with_a_warning() {
    let src =
        "global\n    ssl-default-server-options no-tls-tickets\n\
         frontend web\n    bind :80\n    mode http\n    acl h hdr(host) -i a.example.com\n    use_backend app if h\n\
         backend app\n    mode http\n    server s1 10.0.0.1:8443 ssl verify none\n";
    let (cfg, d) = ok(src);
    assert!(has_warning(&d, 2, "no-tls-tickets"), "{d:#?}");
    assert!(!only_proxy(&cfg, "a.example.com").backend_tls.session_reuse);
}

#[test]
fn a_server_without_ssl_is_not_changed_by_the_defaults() {
    let src =
        "global\n    ssl-default-server-options no-tlsv13\n\
         frontend web\n    bind :80\n    mode http\n    acl h hdr(host) -i a.example.com\n    use_backend app if h\n\
         backend app\n    mode http\n    server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    assert_eq!(only_proxy(&cfg, "a.example.com").backend_tls, Default::default());
}

#[test]
fn force_of_tls11_for_servers_is_an_error() {
    let d = fail(&format!("global\n    ssl-default-server-options force-tlsv11\n{}", http_only()));
    assert!(has_error(&d, 2, "force-tlsv11"), "{d:#?}");
}

#[test]
fn tune_ssl_lifetime_and_cachesize_are_the_sessions_of_every_listener() {
    let (cfg, _) = ok(&with_global(&["tune.ssl.lifetime 90s", "tune.ssl.cachesize 500"], &format!(":443 ssl {CERT}")));
    assert_eq!((cfg.tls.policy.session_lifetime, cfg.tls.policy.session_cache), (std::time::Duration::from_secs(90), 500));
    let (cfg, _) = ok(&with_global(&["tune.ssl.cachesize 0"], &format!(":443 ssl {CERT}")));
    assert_eq!(cfg.tls.policy.session_cache, 0);
    let (cfg, _) = ok(&with_global(&[], &format!(":443 ssl {CERT}")));
    assert_eq!((cfg.tls.policy.session_lifetime, cfg.tls.policy.session_cache), (std::time::Duration::from_secs(300), 20_000), "HAProxy's defaults");
}

#[test]
fn the_size_of_records_and_the_compression_of_certificates_are_carried_over() {
    let policy = |lines: &[&str]| ok(&with_global(lines, &format!(":443 ssl {CERT}")));
    let of = |lines: &[&str]| {
        let (cfg, _) = policy(lines);
        (cfg.tls.policy.max_record, cfg.tls.policy.certificate_compression)
    };
    assert_eq!(of(&[]), (None, true));
    assert_eq!(of(&["tune.ssl.hard-maxrecord 4096", "tune.ssl.certificate-compression off"]), (Some(4096), false));
    assert_eq!(of(&["tune.ssl.hard-maxrecord 0", "tune.ssl.certificate-compression auto"]), (None, true));
    assert_eq!(of(&["tune.ssl.hard-maxrecord 60000"]), (None, true), "no record is larger than 16 KiB anyway");
    let (cfg, d) = policy(&["tune.ssl.hard-maxrecord 10"]);
    assert!(cfg.tls.policy.max_record == Some(256) && has_warning(&d, 2, "256"));
    let (cfg, d) = policy(&["tune.ssl.maxrecord 1400"]);
    assert!(cfg.tls.policy.max_record.is_none() && has_warning(&d, 2, "tune.ssl.maxrecord не переносится"));
}

/// They are a setting of the process, written once, also when no listener is one of HTTPS.
#[test]
fn a_tcp_listener_has_the_sessions_of_the_global_section_too() {
    let src = format!("global\n    tune.ssl.lifetime 1m\n    tune.ssl.cachesize 500\nlisten db\n    mode tcp\n    bind :5433 ssl {CERT}\n    server s1 10.0.0.1:5432\n");
    let (cfg, _) = ok(&src);
    for policy in [&cfg.tls.policy, &cfg.tcp[0].tls.as_ref().unwrap().policy] {
        assert_eq!((policy.session_lifetime, policy.session_cache), (std::time::Duration::from_secs(60), 500));
    }
}

#[test]
fn the_limit_of_key_updates_is_the_one_that_is_always_there() {
    let (_, d) = ok(&with_global(&["tune.ssl.keyupdate-rate-limit 100"], &format!(":443 ssl {CERT}")));
    assert!(d.iter().any(|x| x.line == 2 && x.message.contains("KeyUpdate")), "{d:#?}");
    let d = fail(&with_global(&["tune.ssl.keyupdate-rate-limit many"], &format!(":443 ssl {CERT}")));
    assert!(has_error(&d, 2, "many"), "{d:#?}");
}

#[test]
fn tune_ssl_keylog_is_carried_with_a_warning() {
    let (cfg, d) = ok(&with_global(&["tune.ssl.keylog off"], &format!(":443 ssl {CERT}")));
    assert!(!cfg.tls.keylog && !d.iter().any(|x| x.message.contains("keylog")), "{d:#?}");
    let (cfg, d) = ok(&with_global(&["tune.ssl.keylog on"], &format!(":443 ssl {CERT}")));
    assert!(cfg.tls.keylog && d.iter().any(|x| x.line == 2 && x.message.contains("расшифрует")), "{d:#?}");
    assert!(has_error(&fail(&with_global(&["tune.ssl.keylog maybe"], &format!(":443 ssl {CERT}"))), 2, "on или off"));
}

#[test]
fn the_updating_of_ocsp_answers_is_carried_over() {
    let of = |lines: &[&str]| ok(&with_global(lines, &format!(":443 ssl {CERT}"))).0.tls.ocsp;
    let secs = std::time::Duration::from_secs;
    assert_eq!(of(&[]), Default::default());
    let all = of(&["ocsp-update.mode on", "ocsp-update.mindelay 60", "ocsp-update.maxdelay 7200", "ocsp-update.timeout 2s", "ocsp-update.httpproxy 10.0.0.9:3128"]);
    assert_eq!((all.update, all.min_delay, all.max_delay, all.timeout, all.proxy.as_deref()), (true, secs(60), secs(7200), secs(2), Some("http://10.0.0.9:3128")));
    let old = of(&["tune.ssl.ocsp-update.mindelay 30", "tune.ssl.ocsp-update.maxdelay 40"]);
    assert_eq!((old.update, old.min_delay, old.max_delay), (false, secs(30), secs(40)));
    assert!(!of(&["ocsp-update.mode on", "ocsp-update.disable on"]).update);
    let d = fail(&with_global(&["ocsp-update.mode maybe"], &format!(":443 ssl {CERT}")));
    assert!(has_error(&d, 2, "on или off"), "{d:#?}");
}

#[test]
fn the_check_of_client_certificates_is_carried_over() {
    let src = format!(
        "frontend web\n    bind :443 ssl {CERT} ca-file /etc/ca.pem verify optional\n    mode http\n\
         \x20   http-request do-ocsp-request status-var txn.s reason-var txn.r\n    http-request deny if {{ var(txn.s) -m str revoked }}\n\
         \x20   default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n"
    );
    ok(&src);
    let yaml = conv(&src).yaml.expect("yaml");
    assert!(yaml.contains("do-ocsp-request status-var txn.s reason-var txn.r"), "{yaml}");
}

/// Without a unit it is seconds, as in HAProxy, and so are the other times of this kind.
#[test]
fn the_life_of_a_session_is_in_seconds() {
    for (written, seconds) in [("300", 300), ("5m", 300), ("2000ms", 2)] {
        let src = format!("global\n    tune.ssl.lifetime {written}\nfrontend web\n    bind :443 ssl crt /a.pem\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:80\n");
        let (cfg, _) = ok(&src);
        assert_eq!(cfg.tls.policy.session_lifetime, std::time::Duration::from_secs(seconds), "{written}");
    }
}
