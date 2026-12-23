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
fn ignoring_certificate_errors_is_refused_so_nothing_passes_that_was_not_verified() {
    for word in ["crt-ignore-err all", "ca-ignore-err all", "crt-ignore-err 10,20"] {
        let d = fail(&https(&format!(":443 ssl {CERT} {word}")));
        assert!(has_error(&d, 2, word.split(' ').next().unwrap()), "{word}: {d:#?}");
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
fn signature_algorithm_lists_are_errors_on_binds_and_servers() {
    let d = fail(&https(&format!(":443 ssl {CERT} sigalgs ECDSA+SHA256")));
    assert!(has_error(&d, 2, "sigalgs"), "{d:#?}");
    let d = fail(&https(&format!(":443 ssl {CERT} client-sigalgs RSA-PSS+SHA256")));
    assert!(has_error(&d, 2, "client-sigalgs"), "{d:#?}");
    let src = https(":80").replace("server s1 10.0.0.1:8080", "server s1 10.0.0.1:8080 ssl sigalgs ECDSA+SHA256");
    let d = fail(&src);
    assert!(has_error(&d, 13, "sigalgs"), "{d:#?}");
}

#[test]
fn no_ca_names_only_tunes_so_it_is_a_warning_and_the_conversion_goes_on() {
    let (_, d) = ok(&https(&format!(":443 ssl {CERT} no-ca-names")));
    assert!(has_warning(&d, 2, "no-ca-names"), "{d:#?}");
}
