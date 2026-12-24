//! `crt-store`, the global `crt-base` and the `acme` section.
//! Each keyword either becomes what it says or is an error with its line: nothing is accepted
//! and then ignored.
use uniproxy_config::model::CertRef;
use crate::common;
use common::*;
use std::path::PathBuf;

/// An HTTPS frontend with the given `bind` line, the same routes on :80 (an `auto` site needs
/// HTTP for ACME), and a backend behind them.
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

#[test]
fn global_crt_base_starts_the_relative_crt_paths() {
    let src = format!("global\n    crt-base /etc/ssl/certs\n{}", https(":443 ssl crt a.pem crt /etc/b.pem"));
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tls.certs, vec![CertRef::Path(PathBuf::from("/etc/ssl/certs/a.pem")), CertRef::Path(PathBuf::from("/etc/b.pem"))]);
}

#[test]
fn crt_store_entries_are_referenced_by_alias_and_start_from_their_base() {
    let src = format!(
        "crt-store web\n\
         \x20   crt-base /etc/ssl/web\n\
         \x20   load crt \"site3.pem\" alias \"site3\"\n\
         \x20   load crt \"site4.pem\"\n\
         {}",
        https(":443 ssl crt \"@web/site3\" crt \"@web/site4.pem\"")
    );
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tls.certs, vec![CertRef::Path(PathBuf::from("/etc/ssl/web/site3.pem")), CertRef::Path(PathBuf::from("/etc/ssl/web/site4.pem"))]);
}

#[test]
fn the_store_crt_base_replaces_the_global_one_for_its_entries() {
    let src = format!(
        "global\n    crt-base /etc/global\n\
         crt-store\n\
         \x20   load crt \"/abs/a.pem\" alias \"a\"\n\
         \x20   load crt \"rel.pem\" alias \"b\"\n\
         {}",
        https(":443 ssl crt \"@/a\" crt \"@/b\"")
    );
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tls.certs, vec![CertRef::Path(PathBuf::from("/abs/a.pem")), CertRef::Path(PathBuf::from("rel.pem"))]);
}

#[test]
fn a_store_key_that_is_not_the_file_key_is_a_pair_of_the_site() {
    let src = format!("crt-store\n    load crt \"a.pem\" key \"other.key\"\n{}", https(":443 ssl crt \"@/a.pem\""));
    let (cfg, _) = ok(&src);
    assert_eq!(
        site(&cfg, "a.example.com").tls,
        uniproxy_config::model::TlsMode::Manual { cert: "a.pem".into(), key: "other.key".into() }
    );
}

#[test]
fn a_store_key_named_file_key_is_the_convention_and_is_accepted() {
    let src = format!("crt-store\n    load crt \"a.pem\" key \"a.pem.key\" alias \"a\"\n{}", https(":443 ssl crt \"@/a\""));
    let (cfg, _) = ok(&src);
    assert!(cfg.tls.certs.is_empty());
    assert_eq!(
        site(&cfg, "a.example.com").tls,
        uniproxy_config::model::TlsMode::Manual { cert: "a.pem".into(), key: "a.pem".into() }
    );
}

#[test]
fn a_store_load_option_that_is_not_supported_is_an_error() {
    let src = format!("crt-store\n    load crt \"a.pem\" ocsp \"a.ocsp\"\n{}", https(":443 ssl crt \"@/a.pem\""));
    let d = fail(&src);
    assert!(has_error(&d, 2, "параметр \"ocsp\" не переносится"), "{d:#?}");
}

#[test]
fn every_load_option_that_is_not_carried_over_is_an_error_with_its_line() {
    for option in ["domains \"a.example.com\"", "ips \"192.0.2.1\"", "generate-dummy on", "keytype ECDSA", "bits 2048", "curves P-384"] {
        let src = format!("crt-store\n    load crt \"a.pem\" {option}\n{}", https(":443 ssl crt \"@/a.pem\""));
        let d = fail(&src);
        let word = option.split(' ').next().unwrap();
        assert!(has_error(&d, 2, &format!("параметр \"{word}\" не переносится")), "{option}: {d:#?}");
    }
}

#[test]
fn a_store_key_base_is_the_directory_of_a_relative_key() {
    let src = format!("crt-store\n    key-base /etc/keys\n    load crt \"/a.pem\" key a.pem.key alias \"x\"\n{}", https(":443 ssl crt \"@/x\""));
    let (cfg, _) = ok(&src);
    assert_eq!(
        site(&cfg, "a.example.com").tls,
        uniproxy_config::model::TlsMode::Manual { cert: "/a.pem".into(), key: "/etc/keys/a.pem.key".into() }
    );
}

#[test]
fn a_reference_to_a_missing_entry_is_an_error_at_the_bind_line() {
    let src = format!("crt-store web\n    load crt \"a.pem\" alias \"a\"\n{}", https(":443 ssl crt \"@web/nope\""));
    let d = fail(&src);
    assert!(has_error(&d, 4, "не найден в crt-store"), "{d:#?}");
}

#[test]
fn the_global_key_base_without_a_key_line_is_accepted() {
    let src = format!("global\n    key-base /etc/keys\n{}", https(":443 ssl crt /etc/a.pem"));
    let _ = ok(&src);
}

#[test]
fn acme_directory_and_contact_become_the_tls_block() {
    let src = format!(
        "acme LE\n\
         \x20   directory https://acme-staging-v02.api.letsencrypt.org/directory\n\
         \x20   contact mailto:ops@example.com\n\
         \x20   keytype ECDSA\n\
         \x20   curves P-256\n\
         \x20   challenge http-01\n\
         \x20   reuse-key off\n\
         {}",
        https(":443 ssl crt /etc/a.pem")
    );
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tls.acme_ca.as_deref(), Some("https://acme-staging-v02.api.letsencrypt.org/directory"));
    assert_eq!(cfg.tls.acme_email.as_deref(), Some("ops@example.com"));
}

#[test]
fn an_acme_section_without_a_key_type_warns_that_the_key_is_p256() {
    let src = format!("acme LE\n    directory https://ca.example/dir\n{}", https(":443 ssl crt /etc/a.pem"));
    let (_, d) = ok(&src);
    assert!(has_warning(&d, 1, "ECDSA P-384"), "{d:#?}");
}

#[test]
fn acme_keywords_that_uniproxy_does_not_do_are_errors_with_their_line() {
    for (line, needle) in [
        ("challenge dns-01", "challenge dns-01 не переносится"),
        ("keytype RSA", "keytype RSA не переносится"),
        ("curves P-384", "curves P-384 не переносится"),
        ("bits 2048", "bits не переносится"),
        ("account-key /etc/acme/a.key", "account-key не переносится"),
        ("reuse-key on", "reuse-key on не переносится"),
        ("profile shortlived", "profile не переносится"),
        ("eab-key-id kid", "eab-key-id не переносится"),
        ("map /etc/acme.map", "map не переносится"),
    ] {
        let src = format!("acme LE\n    directory https://ca.example/dir\n    {line}\n{}", https(":443 ssl crt /etc/a.pem"));
        let d = fail(&src);
        assert!(has_error(&d, 3, needle), "{line}: {d:#?}");
    }
}

#[test]
fn an_acme_section_needs_a_directory_and_one_contact() {
    let d = fail(&format!("acme LE\n    contact ops@example.com\n{}", https(":443 ssl crt /etc/a.pem")));
    assert!(has_error(&d, 1, "нужен directory"), "{d:#?}");
    let d = fail(&format!(
        "acme LE\n    directory https://ca.example/dir\n    contact a@example.com\n    contact b@example.com\n{}",
        https(":443 ssl crt /etc/a.pem")
    ));
    assert!(has_error(&d, 4, "одну почту"), "{d:#?}");
}
