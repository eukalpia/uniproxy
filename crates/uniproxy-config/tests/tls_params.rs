//! TLS parameters of the top-level `tls` block, `client_auth.crl` and `backend_tls`: the values
//! that are accepted, and each impossible combination or unknown name as an error.

use std::path::PathBuf;

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

fn load(src: &str) -> Config {
    match from_yaml(src, "config.yaml") {
        Ok(c) => c,
        Err(list) => {
            let lines: Vec<String> = list.iter().map(|e| e.to_string()).collect();
            panic!("expected Ok, got errors:\n{}", lines.join("\n"));
        }
    }
}

/// The error texts of a configuration that must not load.
fn errors(src: &str) -> String {
    match from_yaml(src, "config.yaml") {
        Ok(_) => panic!("expected errors for:\n{src}"),
        Err(list) => list.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"),
    }
}

fn assert_error(src: &str, needle: &str) {
    let text = errors(src);
    assert!(text.contains(needle), "wanted {needle:?} in:\n{text}");
}

#[test]
fn listener_defaults_keep_todays_behaviour() {
    let c = load(SITE);
    assert_eq!(c.tls.min_version, TlsVersion::Tls12);
    assert_eq!(c.tls.max_version, TlsVersion::Tls13);
    assert!(c.tls.cipher_suites.is_empty() && c.tls.curves.is_empty());
    assert!(c.tls.tickets);
}

#[test]
fn listener_versions_suites_curves_and_tickets_are_decoded() {
    let c = load(&format!(
        "tls:\n  min_version: \"1.3\"\n  max_version: \"1.3\"\n  cipher_suites: [TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256]\n  curves: [X25519, prime256v1]\n  tickets: false\n{SITE}"
    ));
    assert_eq!((c.tls.min_version, c.tls.max_version), (TlsVersion::Tls13, TlsVersion::Tls13));
    assert_eq!(c.tls.cipher_suites, ["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"]);
    assert_eq!(c.tls.curves, ["X25519", "prime256v1"]);
    assert!(!c.tls.tickets);
}

#[test]
fn openssl_and_iana_spellings_of_suites_are_accepted() {
    let c = load(&format!(
        "tls:\n  cipher_suites: [ECDHE-RSA-AES128-GCM-SHA256, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_AES_256_GCM_SHA384]\n{SITE}"
    ));
    assert_eq!(c.tls.cipher_suites.len(), 3);
}

#[test]
fn client_auth_crl_is_kept_per_site() {
    let c = load("sites:\n  a.com:\n    to: a:1\n    client_auth: { ca: /etc/ca.pem, crl: /etc/crl.pem }\n  b.com:\n    to: b:1\n    client_auth: { ca: /etc/ca.pem }\n");
    let of = |i: usize| c.sites[i].client_auth.clone().expect("client_auth");
    let auth = |crl| ClientAuth { ca: PathBuf::from("/etc/ca.pem"), required: true, crl };
    assert_eq!((of(0), of(1)), (auth(Some(PathBuf::from("/etc/crl.pem"))), auth(None)));
}

#[test]
fn tls_1_0_and_1_1_are_named_as_unsupported() {
    for v in ["1.0", "1.1"] {
        assert_error(&format!("tls: {{ min_version: \"{v}\" }}\n{SITE}"), "не поддерживается");
        assert_error(&format!("tls: {{ max_version: \"{v}\" }}\n{SITE}"), "не поддерживается");
    }
}

#[test]
fn min_above_max_is_an_error() {
    assert_error(&format!("tls: {{ min_version: \"1.3\", max_version: \"1.2\" }}\n{SITE}"), "min_version выше max_version");
}

#[test]
fn unknown_suite_lists_the_supported_names() {
    let text = errors(&format!("tls:\n  cipher_suites: [TLS_RSA_WITH_RC4_128_SHA]\n{SITE}"));
    assert!(text.contains("неизвестный набор шифров \"TLS_RSA_WITH_RC4_128_SHA\""), "{text}");
    assert!(text.contains("TLS_AES_128_GCM_SHA256") && text.contains("ECDHE-RSA-AES128-GCM-SHA256"), "{text}");
}

#[test]
fn unknown_curve_lists_the_supported_names() {
    let text = errors(&format!("tls:\n  curves: [secp521r1]\n{SITE}"));
    assert!(text.contains("неизвестная кривая \"secp521r1\""), "{text}");
    assert!(text.contains("X25519") && text.contains("P-384"), "{text}");
}

#[test]
fn an_empty_list_is_an_error() {
    assert_error(&format!("tls:\n  cipher_suites: []\n{SITE}"), "список пуст");
    assert_error(&format!("tls:\n  curves: []\n{SITE}"), "список пуст");
}

#[test]
fn a_list_that_leaves_an_allowed_version_without_suites_is_an_error() {
    // Default versions allow 1.2, and a list of TLS 1.3 suites has none for it.
    assert_error(&format!("tls:\n  cipher_suites: [TLS_AES_128_GCM_SHA256]\n{SITE}"), "нет ни одного набора для TLS 1.2");
    // Only 1.2 allowed, and the list has only TLS 1.3 suites.
    assert_error(
        &format!("tls:\n  max_version: \"1.2\"\n  cipher_suites: [TLS_AES_128_GCM_SHA256]\n{SITE}"),
        "нет ни одного набора для TLS 1.2",
    );
    // Only 1.3 allowed: a list with TLS 1.3 suites alone is fine.
    load(&format!("tls:\n  min_version: \"1.3\"\n  cipher_suites: [TLS_AES_128_GCM_SHA256]\n{SITE}"));
}

#[test]
fn backend_tls_keys_are_decoded() {
    let c = load(
        "sites:\n  a.com:\n    to: https://b.internal:443\n    backend_tls: { verify_host: right.test, crl: /etc/b-crl.pem, cert: /etc/c.pem, key: /etc/c.key, min_version: \"1.3\", max_version: \"1.3\", cipher_suites: [TLS_AES_256_GCM_SHA384], curves: [P-256] }\n",
    );
    let backend = match &c.sites[0].routes[0].action {
        Action::Proxy(p) => p.backend_tls.clone(),
        _ => panic!("not a proxy"),
    };
    assert_eq!(backend.verify_host.as_deref(), Some("right.test"));
    assert_eq!(backend.crl, Some(PathBuf::from("/etc/b-crl.pem")));
    assert_eq!((backend.cert, backend.key), (Some(PathBuf::from("/etc/c.pem")), Some(PathBuf::from("/etc/c.key"))));
    assert_eq!((backend.min_version, backend.max_version), (TlsVersion::Tls13, TlsVersion::Tls13));
    assert_eq!(backend.cipher_suites, ["TLS_AES_256_GCM_SHA384"]);
    assert_eq!(backend.curves, ["P-256"]);
}

#[test]
fn backend_tls_verify_false_with_verify_host_or_crl_is_an_error() {
    assert_error(
        "sites:\n  a.com:\n    to: https://b.internal:443\n    backend_tls: { verify: false, verify_host: x.test }\n",
        "verify_host и crl не имеют смысла при verify: false",
    );
    assert_error(
        "sites:\n  a.com:\n    to: https://b.internal:443\n    backend_tls: { verify: false, crl: /etc/crl.pem }\n",
        "verify_host и crl не имеют смысла при verify: false",
    );
}

#[test]
fn backend_tls_cert_needs_key_and_key_needs_cert() {
    for body in ["cert: /etc/c.pem", "key: /etc/c.key"] {
        assert_error(
            &format!("sites:\n  a.com:\n    to: https://b.internal:443\n    backend_tls: {{ {body} }}\n"),
            "cert и key задаются только вместе",
        );
    }
}

#[test]
fn backend_tls_min_above_max_and_bad_names_are_errors() {
    assert_error(
        "sites:\n  a.com:\n    to: https://b.internal:443\n    backend_tls: { min_version: \"1.3\", max_version: \"1.2\" }\n",
        "min_version выше max_version",
    );
    assert_error(
        "sites:\n  a.com:\n    to: https://b.internal:443\n    backend_tls: { curves: [P-999] }\n",
        "неизвестная кривая",
    );
    assert_error(
        "sites:\n  a.com:\n    to: https://b.internal:443\n    backend_tls: { cipher_suites: [NOPE] }\n",
        "неизвестный набор шифров",
    );
    assert_error(
        "sites:\n  a.com:\n    to: https://b.internal:443\n    backend_tls: { min_version: \"1.0\" }\n",
        "не поддерживается",
    );
    assert_error(
        "sites:\n  a.com:\n    to: https://b.internal:443\n    backend_tls: { verify_host: \"bad name!\" }\n",
        "неверное имя verify_host",
    );
}

#[test]
fn backend_tls_suite_coverage_is_checked_like_the_listeners() {
    assert_error(
        "sites:\n  a.com:\n    to: https://b.internal:443\n    backend_tls: { cipher_suites: [TLS_AES_128_GCM_SHA256] }\n",
        "нет ни одного набора для TLS 1.2",
    );
}
