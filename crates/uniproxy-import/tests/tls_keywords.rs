//! The `bind` and `server` keywords of TLS that UniProxy does or does not carry over: what cannot
//! be done is an error with its line, what only tunes is a warning.
use crate::common::*;
use uniproxy_config::model::TlsVersion;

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

const CERT: &str = "crt /etc/a.pem";

#[test]
fn bind_force_tlsv12_and_tlsv13_pin_the_listener_to_one_version() {
    let (cfg, _) = ok(&https(&format!(":443 ssl {CERT} force-tlsv12")));
    assert_eq!((cfg.tls.policy.min_version, cfg.tls.policy.max_version), (TlsVersion::Tls12, TlsVersion::Tls12));
    let (cfg, _) = ok(&https(&format!(":443 ssl {CERT} force-tlsv13")));
    assert_eq!((cfg.tls.policy.min_version, cfg.tls.policy.max_version), (TlsVersion::Tls13, TlsVersion::Tls13));
}

#[test]
fn bind_force_of_an_old_version_is_an_error_with_its_line() {
    for word in ["force-sslv3", "force-tlsv10", "force-tlsv11"] {
        let d = fail(&https(&format!(":443 ssl {CERT} {word}")));
        assert!(has_error(&d, 2, word), "{word}: {d:#?}");
    }
}

#[test]
fn errors_of_client_certificates_that_are_ignored_there_are_ignored_here() {
    let ignored = |words: &str| {
        let (cfg, notes) = ok(&https(&format!(":443 ssl {CERT} ca-file /etc/ca.pem verify optional {words}")));
        let ignored = site(&cfg, "a.example.com").client_auth.clone().expect("client_auth").ignored;
        ((ignored.leaf.names(), ignored.ca.names()), notes)
    };
    assert_eq!(ignored("crt-ignore-err all ca-ignore-err all").0, (vec!["all"], vec!["all"]));
    let two = "crt-ignore-err X509_V_ERR_CERT_REVOKED,X509_V_ERR_CERT_HAS_EXPIRED ca-ignore-err 10,20";
    assert_eq!(ignored(two).0, (vec!["CERT_HAS_EXPIRED", "CERT_REVOKED"], vec!["CERT_HAS_EXPIRED", "UNABLE_TO_GET_ISSUER_CERT_LOCALLY"]));
    // Each word adds to those before it.
    assert_eq!(ignored("crt-ignore-err 10 crt-ignore-err 23").0, (vec!["CERT_HAS_EXPIRED", "CERT_REVOKED"], vec![]));
    // One that rustls does not tell apart goes on keeping clients out, and is named.
    let (names, notes) = ignored("crt-ignore-err 10,X509_V_ERR_EXCLUDED_VIOLATION");
    assert_eq!(names, (vec!["CERT_HAS_EXPIRED"], vec![]));
    assert!(notes.iter().any(|d| d.line == 2 && d.message.contains("X509_V_ERR_EXCLUDED_VIOLATION")), "{notes:#?}");
    // Without `verify` nobody is asked for a certificate.
    let (_, notes) = ok(&https(&format!(":443 ssl {CERT} crt-ignore-err all")));
    assert!(notes.iter().any(|d| d.line == 2 && d.message.contains("crt-ignore-err")), "{notes:#?}");
    for wrong in ["X509_V_ERR_NOTHING", "0", "CERT_HAS_EXPIRED", "1000"] {
        let d = fail(&https(&format!(":443 ssl {CERT} ca-file /etc/ca.pem verify optional crt-ignore-err {wrong}")));
        assert!(has_error(&d, 2, wrong), "{wrong}: {d:#?}");
    }
}

#[test]
fn a_second_verify_ca_file_and_signing_on_the_fly_are_errors() {
    let d = fail(&https(&format!(":443 ssl {CERT} ca-verify-file /etc/root.pem")));
    assert!(has_error(&d, 2, "ca-verify-file"), "{d:#?}");
    for word in ["generate-certificates", "ca-sign-file /etc/ca.pem", "ca-sign-pass secret"] {
        let d = fail(&https(&format!(":443 ssl {CERT} {word}")));
        assert!(has_error(&d, 2, word.split(' ').next().unwrap()), "{word}: {d:#?}");
    }
}

#[test]
fn signature_algorithm_lists_are_taken_on_binds_and_servers_and_a_bad_name_is_an_error() {
    let (cfg, _) = ok(&https(&format!(":443 ssl {CERT} sigalgs ECDSA+SHA256 client-sigalgs RSA-PSS+SHA256")));
    let tls = &cfg.tls.policy;
    assert_eq!((tls.sigalgs.as_slice(), tls.client_sigalgs.as_slice()), (&["ECDSA+SHA256".to_string()][..], &["RSA-PSS+SHA256".to_string()][..]));
    let d = fail(&https(&format!(":443 ssl {CERT} sigalgs ECDSA+SHA512")));
    assert!(has_error(&d, 2, "ECDSA+SHA512"), "{d:#?}");
    let d = fail(&https(&format!(":443 ssl {CERT} client-sigalgs ed448")));
    assert!(has_error(&d, 2, "ed448"), "{d:#?}");
    let src = https(":80").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 ssl sigalgs ECDSA+SHA256");
    let (cfg, _) = ok(&src);
    assert_eq!(only_proxy(&cfg, "a.example.com").backend_tls.sigalgs, ["ECDSA+SHA256"]);
    let d = fail(&https(":80").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 ssl sigalgs RSA+SHA1"));
    assert!(has_error(&d, 13, "RSA+SHA1"), "{d:#?}");
}

#[test]
fn no_ca_names_only_tunes_so_it_is_a_warning_and_the_conversion_goes_on() {
    let (_, d) = ok(&https(&format!(":443 ssl {CERT} no-ca-names")));
    assert!(has_warning(&d, 2, "no-ca-names"), "{d:#?}");
}

#[test]
fn tls_ticket_keys_is_the_file_of_the_listener_and_is_not_used_without_tickets() {
    let (cfg, _) = ok(&https(&format!(":443 ssl {CERT} tls-ticket-keys /etc/uniproxy/tickets.key")));
    assert_eq!(cfg.tls.policy.ticket_keys.as_deref(), Some(std::path::Path::new("/etc/uniproxy/tickets.key")));
    let d = fail(&https(&format!(":443 ssl {CERT} tls-ticket-keys /etc/k no-tls-tickets")));
    assert!(has_error(&d, 2, "tls-ticket-keys"), "{d:#?}");
    let d = fail(&https(&format!(":443 ssl {CERT} tls-ticket-keys")));
    assert!(has_error(&d, 2, "без значения"), "{d:#?}");
}

/// The order counts: the first that the client has as well is taken.
#[test]
fn alpn_of_a_bind_for_sites_is_that_of_its_listener() {
    let of = |words: &str| {
        let (cfg, notes) = ok(&https(&format!(":443 ssl {CERT} {words}")));
        (cfg.listen.https_opts.alpn, notes)
    };
    let list = |names: &[&str]| Some(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>());
    for by_itself in ["", "alpn h2,http/1.1", "alpn h2,http/1.1,http/1.0", "proto h1 alpn http/1.1"] {
        assert_eq!(of(by_itself).0, None, "{by_itself}");
    }
    assert_eq!(of("alpn http/1.1").0, list(&["http/1.1"]));
    assert_eq!(of("alpn http/1.1,h2").0, list(&["http/1.1", "h2"]));
    assert_eq!(of("no-alpn").0, list(&[]));
    assert_eq!(of("alpn h2 alpn http/1.1").0, list(&["http/1.1"]), "each one replaces the one before it");
    let (alpn, notes) = of("alpn h2,spdy/3");
    assert_eq!(alpn, list(&["h2"]));
    assert!(notes.iter().any(|d| d.line == 2 && d.message.contains("spdy/3")), "{notes:#?}");
    assert_eq!(of("alpn spdy/3").0, list(&[]), "HAProxy agrees on it with nobody who speaks HTTP");
    // Two addresses of one frontend are one listener here.
    let src = https(&format!(":443 ssl {CERT} alpn http/1.1")).replacen("    mode http\n", &format!("    bind :8443 ssl {CERT}\n    mode http\n"), 1);
    let (cfg, notes) = ok(&src);
    assert_eq!(cfg.listen.https_opts.alpn, list(&["http/1.1"]));
    assert!(notes.iter().any(|d| d.line == 3 && d.message.contains("alpn")), "{notes:#?}");
}

#[test]
fn allow_0rtt_goes_to_the_listener_where_there_can_be_early_data() {
    let of = |global: &str, bind: &str| {
        let (cfg, notes) = ok(&format!("{global}{}", https(&format!(":443 ssl {CERT} {bind}"))));
        let left_out = notes.iter().any(|d| d.message.contains("allow-0rtt опущен"));
        (cfg.listen.https_opts.early_data, left_out)
    };
    assert_eq!(of("", ""), (false, false));
    assert_eq!(of("", "allow-0rtt"), (true, false));
    assert_eq!(of("", "allow-0rtt ssl-max-ver TLSv1.2"), (false, true));
    assert_eq!(of("", "allow-0rtt tls-ticket-keys /etc/keys"), (false, true));
    assert_eq!(of("global\n    tune.ssl.cachesize 0\n", "allow-0rtt"), (false, true));
}

#[test]
fn allow_0rtt_of_a_server_and_of_a_quic_bind_are_carried() {
    let with = |server: &str| {
        let (cfg, _) = ok(&https(":80").replace("server s1 10.0.0.1:8080", &format!("server s1 10.0.0.1:8080 {server}")));
        only_proxy(&cfg, "a.example.com").clone()
    };
    assert!(with("ssl allow-0rtt").backend_tls.early_data);
    assert!(!with("ssl").backend_tls.early_data && !with("ssl allow-0rtt no-ssl-reuse").backend_tls.early_data);
    let quic = |more: &str| {
        let src = https(&format!(":443 ssl {CERT}")).replacen("    mode http\n", &format!("    bind quic4@:443 ssl {CERT} alpn h3 {more}\n    mode http\n"), 1);
        ok(&src).0.listen.http3.expect("HTTP/3").early_data
    };
    assert!(quic("allow-0rtt") && !quic(""));
}

/// What rustls has no part of: left out with the reason where the connections go on as well without it, and refused
/// where they would not.
#[test]
fn what_the_tls_library_cannot_do_is_said_with_its_line() {
    let of = |bind: &str, server: &str| format!("frontend f\n    mode http\n    bind :443 ssl crt /a.pem {bind}\n    default_backend b\nbackend b\n    mode http\n    server s 10.0.0.1:443 ssl verify none {server}\n");
    for (bind, server, line, says) in [
        ("ktls on", "", 3, "ktls опущен"),
        ("", "ktls on", 7, "ktls опущен"),
        ("", "pha", 7, "после рукопожатия"),
        ("", "renegotiate", 7, "no_renegotiation"),
        ("", "quic-cc-algo bbr", 7, "к серверам по QUIC не ходит"),
    ] {
        let (_, d) = ok(&of(bind, server));
        assert!(has_warning(&d, line, says), "{bind}{server}: {d:#?}");
    }
    let (_, d) = ok(&of("ktls off", "ktls off no-pha no-renegotiate"));
    assert!(!d.iter().any(|x| x.message.contains("ktls") || x.message.contains("pha") || x.message.contains("reneg")), "{d:#?}");
    assert!(has_error(&fail(&of("ech /etc/ech", "")), 3, "ech не переносится"));
    assert!(has_error(&fail(&of("ktls maybe", "")), 3, "on или off"));
}
