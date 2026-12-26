//! The top-level `acme` block: named sections, and `tls: {acme: NAME}` for a site.

use std::path::PathBuf;
use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{AcmeChallengeType, AcmeKeyCurve, TlsMode};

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
fn a_section_has_the_keys_of_the_tls_block_without_the_prefix() {
    let c = load(
        "acme:\n\
         \x20 internal:\n\
         \x20   ca: https://ca.internal/directory\n\
         \x20   email: ops@example.com\n\
         \x20   challenge: dns-01\n\
         \x20   dns_cli: true\n\
         \x20   dns_timeout: 5m\n\
         \x20   key_curve: P-384\n\
         \x20   account_key: /etc/uniproxy/internal.key\n\
         \x20   eab: {key_id_file: /etc/uniproxy/kid, mac_key_file: /etc/uniproxy/mac}\n\
         sites:\n  a.internal.example:\n    to: a:1\n    tls: { acme: internal }\n",
    );
    let s = &c.acme[0];
    assert_eq!(s.name, "internal");
    assert_eq!(s.section.ca.as_deref(), Some("https://ca.internal/directory"));
    assert_eq!(s.section.email.as_deref(), Some("ops@example.com"));
    assert_eq!(s.section.challenge, AcmeChallengeType::Dns01);
    assert!(s.section.dns_cli);
    assert_eq!(s.section.dns_timeout, Some(Duration::from_secs(300)));
    assert_eq!(s.section.key_curve, AcmeKeyCurve::P384);
    assert_eq!(s.section.account_key, Some(PathBuf::from("/etc/uniproxy/internal.key")));
    assert!(s.section.eab.is_some());
    assert_eq!(c.sites[0].tls, TlsMode::Auto { section: "internal".into() });
}

#[test]
fn tls_auto_and_no_tls_key_are_the_default_section() {
    let c = load("sites:\n  a.example.com:\n    to: a:1\n    tls: auto\n  b.example.com:\n    to: a:1\n");
    assert!(c.acme.is_empty());
    assert_eq!(c.sites[0].tls, TlsMode::Auto { section: "default".into() });
    assert_eq!(c.sites[1].tls, TlsMode::Auto { section: "default".into() });
}

#[test]
fn the_tls_keys_are_still_the_default_section() {
    let c = load("tls:\n  acme_ca: https://ca.example/dir\n  acme_challenge: dns-01\n  acme_dns_cli: true\nsites:\n  a.example.com:\n    to: a:1\n");
    assert_eq!(c.tls.default_acme().ca.as_deref(), Some("https://ca.example/dir"));
    assert_eq!(c.tls.default_acme().challenge, AcmeChallengeType::Dns01);
}

#[test]
fn a_site_names_a_section_that_must_exist() {
    let e = errors("acme:\n  internal: {ca: https://ca.internal/dir}\nsites:\n  a.example.com:\n    to: a:1\n    tls: { acme: other }\n");
    assert!(e.contains("acme.other"), "{e}");
    assert!(e.contains("config.yaml:4:"), "the error is at the site's line: {e}");
}

#[test]
fn default_is_the_name_of_the_tls_keys_and_is_refused_as_a_section() {
    let e = errors("acme:\n  default: {ca: https://ca.example/dir}\nsites:\n  a.example.com:\n    to: a:1\n");
    assert!(e.contains("tls.acme_"), "{e}");
}

#[test]
fn a_section_name_is_a_plain_word() {
    for bad in ["bad.name", "has space", "-", ""] {
        let e = errors(&format!("acme:\n  \"{bad}\": {{ca: https://ca.example/dir}}\nsites:\n  a.example.com:\n    to: a:1\n"));
        assert!(e.contains("неверное имя секции"), "{bad}: {e}");
    }
}

#[test]
fn a_section_gets_the_same_checks_as_the_tls_keys() {
    let e = errors("acme:\n  x: {challenge: dns-01}\nsites:\n  a.example.com:\n    to: a:1\n");
    assert!(e.contains("dns_cli") && e.contains("dns_delay"), "{e}");
    let e = errors("acme:\n  x: {challenge: http-01, dns_cli: true}\nsites:\n  a.example.com:\n    to: a:1\n");
    assert!(e.contains("задан без challenge: dns-01"), "{e}");
}

#[test]
fn a_name_in_two_store_entries_is_an_error_with_both_places() {
    let e = errors(
        "acme:\n  internal: {ca: https://ca.internal/dir}\n\
         tls:\n  crt_store:\n    - {acme: internal, domains: [a.example.com]}\n    - {acme: internal, domains: [b.example.com, a.example.com]}\n\
         sites:\n  b.example.com:\n    to: a:1\n",
    );
    assert!(e.contains("a.example.com уже выдаётся: crt_store a.example.com"), "{e}");
    assert!(e.contains("config.yaml:6:") && e.contains("первое объявление: 5:"), "{e}");
}

#[test]
fn a_site_and_a_store_entry_of_another_section_may_not_share_a_name() {
    let e = errors(
        "acme:\n  internal: {ca: https://ca.internal/dir}\n  other: {ca: https://other.example/dir}\n\
         tls:\n  crt_store:\n    - {acme: internal, domains: [a.example.com]}\n\
         sites:\n  a.example.com:\n    to: a:1\n    tls: { acme: other }\n",
    );
    assert!(e.contains("имя a.example.com уже выдаётся: сайт a.example.com"), "{e}");
}

#[test]
fn a_site_of_the_section_of_its_store_entry_is_served_by_it() {
    load(
        "acme:\n  internal: {ca: https://ca.internal/dir}\n\
         tls:\n  crt_store:\n    - {acme: internal, domains: [a.example.com]}\n\
         sites:\n  a.example.com:\n    to: a:1\n    tls: { acme: internal }\n",
    );
}

#[test]
fn the_scheduler_and_the_text_for_the_dns_tool_are_read() {
    let c = load("tls:\n  acme_scheduler: off\n  acme_provider_name: ionos\n  acme_vars: \"zone=example\"\nsites:\n  a.example.com:\n    to: a:1\n");
    assert_eq!(c.tls.acme_scheduler, uniproxy_config::model::AcmeScheduler::Off);
    assert_eq!(c.tls.default_acme().provider_name.as_deref(), Some("ionos"));
    assert_eq!(c.tls.default_acme().vars.as_deref(), Some("zone=example"));
}

#[test]
fn a_quote_in_the_text_for_the_dns_tool_is_an_error() {
    let e = errors("acme:\n  x: {vars: 'a\"b'}\nsites:\n  a.example.com:\n    to: a:1\n");
    assert!(e.contains("vars:"), "{e}");
}

#[test]
fn dns_check_is_read_and_needs_dns_01() {
    let c = load("dns: {servers: [\"127.0.0.1:53\"]}\nacme:\n  x: {challenge: dns-01, dns_check: true}\nsites:\n  a.example.com:\n    to: a:1\n");
    assert!(c.acme[0].section.dns_check);
    let e = errors("dns: {servers: [\"127.0.0.1:53\"]}\nacme:\n  x: {challenge: http-01, dns_check: true}\nsites:\n  a.example.com:\n    to: a:1\n");
    assert!(e.contains("задан без challenge: dns-01"), "{e}");
}

#[test]
fn dns_check_without_servers_in_dns_is_an_error_at_its_place() {
    let e = errors("acme:\n  x: {challenge: dns-01, dns_check: true}\nsites:\n  a.example.com:\n    to: a:1\n");
    assert!(e.contains("acme.x: dns_check") && e.contains("config.yaml:2:"), "{e}");
    let e = errors("tls:\n  acme_challenge: dns-01\n  acme_dns_check: true\n  acme_dns_delay: 1s\ndns: {servers: system}\nsites:\n  a.example.com:\n    to: a:1\n");
    assert!(e.contains("tls: acme_dns_check") && e.contains("config.yaml:3:"), "{e}");
}

fn store(entries: &[&str]) -> String {
    let entries: String = entries.iter().map(|e| format!("    - {e}\n")).collect();
    format!("acme:\n  one: {{ca: https://ca.internal/dir}}\n  two: {{ca: https://ca.internal/dir}}\ntls:\n  crt_store:\n{entries}sites:\n  a.com:\n    to: a:1\n")
}

#[test]
fn the_names_of_a_store_entry_are_names_of_hosts() {
    for bad in ["/etc/uniproxy", "../..", "..", ".", "a/b.example.com", "a..example.com", "a b.example.com", "a.*.example.com", "*", "", "a.example.com/", "-a.example.com"] {
        let e = errors(&store(&[&format!("{{acme: one, domains: [b.example.com, \"{bad}\"]}}")]));
        assert!(e.contains("config.yaml:6:") && e.contains(&format!("неверное имя \"{bad}\"")), "{bad}: {e}");
    }
    let c = load(&store(&["{acme: one, domains: [\"*.Example.com\", example.com, xn--e1afmkfd.example, localhost]}"]));
    assert_eq!(c.tls.crt_store[0].domains, ["*.example.com", "example.com", "xn--e1afmkfd.example", "localhost"]);
}

/// The certificate is stored, shown and served under this name.
#[test]
fn two_store_entries_have_two_names() {
    for (first, second, name) in [
        ("{alias: shop, acme: one, domains: [b.example.com]}", "{alias: shop, acme: one, domains: [c.example.com]}", "shop"),
        ("{alias: shop, acme: one, domains: [b.example.com]}", "{alias: shop, acme: two, domains: [c.example.com]}", "shop"),
        ("{alias: shop, acme: one, domains: [b.example.com]}", "{acme: two, domains: [shop]}", "shop"),
    ] {
        let e = errors(&store(&[first, second]));
        assert!(e.contains("config.yaml:7:") && e.contains(&format!("имя сертификата {name} уже занято")) && e.contains("первое объявление: 6:"), "{e}");
    }
    load(&store(&["{alias: shop, acme: one, domains: [b.example.com]}", "{alias: shop-2, acme: one, domains: [c.example.com]}", "{acme: one, domains: [d.example.com]}"]));
}
