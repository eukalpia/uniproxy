//! `tls.acme_eab`: the external account binding, read from two files when the account is created.
//! The config names the files; the secret is not in it.

use std::path::PathBuf;

use uniproxy_config::from_yaml;
use uniproxy_config::model::AcmeMacAlg;

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

fn load(src: &str) -> uniproxy_config::model::Config {
    match from_yaml(src, "config.yaml") {
        Ok(c) => c,
        Err(list) => panic!("expected Ok, got: {}", list.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n")),
    }
}

fn errors(src: &str) -> String {
    match from_yaml(src, "config.yaml") {
        Ok(_) => panic!("expected errors for:\n{src}"),
        Err(list) => list.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"),
    }
}

#[test]
fn no_binding_unless_configured() {
    assert!(load(SITE).tls.acme_eab.is_none());
}

#[test]
fn binding_files_and_algorithm_are_read() {
    let c = load(&format!(
        "tls:\n  acme_eab: {{key_id_file: /etc/uniproxy/kid, mac_key_file: /etc/uniproxy/mac, mac_alg: HS384}}\n{SITE}"
    ));
    let e = c.tls.acme_eab.expect("binding");
    assert_eq!(e.key_id_file, PathBuf::from("/etc/uniproxy/kid"));
    assert_eq!(e.mac_key_file, PathBuf::from("/etc/uniproxy/mac"));
    assert_eq!(e.mac_alg, AcmeMacAlg::Hs384);
}

#[test]
fn mac_alg_defaults_to_hs256() {
    let c = load(&format!("tls:\n  acme_eab: {{key_id_file: k, mac_key_file: m}}\n{SITE}"));
    assert_eq!(c.tls.acme_eab.expect("binding").mac_alg, AcmeMacAlg::Hs256);
}

#[test]
fn both_files_are_required_and_the_algorithm_is_one_of_three() {
    let e = errors(&format!("tls:\n  acme_eab: {{key_id_file: k}}\n{SITE}"));
    assert!(e.contains("mac_key_file"), "{e}");
    let e = errors(&format!("tls:\n  acme_eab: {{mac_key_file: m}}\n{SITE}"));
    assert!(e.contains("key_id_file"), "{e}");
    let e = errors(&format!("tls:\n  acme_eab: {{key_id_file: k, mac_key_file: m, mac_alg: RS256}}\n{SITE}"));
    assert!(e.contains("RS256"), "{e}");
    let e = errors(&format!("tls:\n  acme_eab: {{key_id_file: k, mac_key_file: m, key_id: x}}\n{SITE}"));
    assert!(e.contains("key_id"), "an unknown key is named: {e}");
}

#[test]
fn profile_key_curve_and_account_key_are_read() {
    let c = load(&format!(
        "tls:\n  acme_profile: shortlived\n  acme_key_curve: P-384\n  acme_account_key: /var/lib/uniproxy/account.pem\n{SITE}"
    ));
    assert_eq!(c.tls.acme_profile.as_deref(), Some("shortlived"));
    assert_eq!(c.tls.acme_key_curve, uniproxy_config::model::AcmeKeyCurve::P384);
    assert_eq!(c.tls.acme_account_key, Some(PathBuf::from("/var/lib/uniproxy/account.pem")));
    let c = load(SITE);
    assert_eq!(c.tls.acme_key_curve, uniproxy_config::model::AcmeKeyCurve::P256);
    assert!(c.tls.acme_profile.is_none() && c.tls.acme_account_key.is_none());
}

#[test]
fn a_bad_profile_or_curve_is_an_error_with_its_value() {
    let e = errors(&format!("tls:\n  acme_profile: \"short lived\"\n{SITE}"));
    assert!(e.contains("acme_profile"), "{e}");
    let e = errors(&format!("tls:\n  acme_key_curve: P-521\n{SITE}"));
    assert!(e.contains("P-521"), "{e}");
}

#[test]
fn dns01_needs_its_delay_and_http01_has_none() {
    let c = load(&format!("tls:\n  acme_challenge: dns-01\n  acme_dns_delay: 30s\n{SITE}"));
    assert_eq!(c.tls.acme_challenge, uniproxy_config::model::AcmeChallengeType::Dns01);
    assert_eq!(c.tls.acme_dns_delay, Some(std::time::Duration::from_secs(30)));
    assert_eq!(load(SITE).tls.acme_challenge, uniproxy_config::model::AcmeChallengeType::Http01);
    let e = errors(&format!("tls:\n  acme_challenge: dns-01\n{SITE}"));
    assert!(e.contains("acme_dns_delay"), "{e}");
    let e = errors(&format!("tls:\n  acme_dns_delay: 5s\n{SITE}"));
    assert!(e.contains("dns-01"), "{e}");
    let e = errors(&format!("tls:\n  acme_challenge: dns-persist-01\n{SITE}"));
    assert!(e.contains("dns-persist-01"), "{e}");
}

#[test]
fn tls_alpn01_needs_no_delay() {
    let c = load(&format!("tls:\n  acme_challenge: tls-alpn-01\n{SITE}"));
    assert_eq!(c.tls.acme_challenge, uniproxy_config::model::AcmeChallengeType::TlsAlpn01);
    assert!(c.tls.acme_dns_delay.is_none());
    let e = errors(&format!("tls:\n  acme_challenge: tls-alpn-01\n  acme_dns_delay: 5s\n{SITE}"));
    assert!(e.contains("dns-01"), "{e}");
}

#[test]
fn dns01_may_wait_for_the_operator_and_the_wait_has_its_own_limit() {
    let c = load(&format!("tls:\n  acme_challenge: dns-01\n  acme_dns_cli: true\n  acme_dns_timeout: 5m\n{SITE}"));
    assert!(c.tls.acme_dns_cli);
    assert!(c.tls.acme_dns_delay.is_none());
    assert_eq!(c.tls.acme_dns_timeout, Some(std::time::Duration::from_secs(300)));
    assert_eq!(load(SITE).tls.acme_dns_timeout, None);
    let e = errors(&format!("tls:\n  acme_challenge: dns-01\n{SITE}"));
    assert!(e.contains("acme_dns_cli"), "{e}");
}
