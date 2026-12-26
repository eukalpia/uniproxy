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
    // Matches HAProxy `cfg_parse_crtstore`: a crt-store without its own `crt-base` inherits the
    // global `crt-base`, and one with its own `crt-base` replaces it.
    let inherited = format!(
        "global\n    crt-base /etc/global\n\
         crt-store\n\
         \x20   load crt \"/abs/a.pem\" alias \"a\"\n\
         \x20   load crt \"rel.pem\" alias \"b\"\n\
         {}",
        https(":443 ssl crt \"@/a\" crt \"@/b\"")
    );
    let (cfg, _) = ok(&inherited);
    assert_eq!(cfg.tls.certs, vec![CertRef::Path(PathBuf::from("/abs/a.pem")), CertRef::Path(PathBuf::from("/etc/global/rel.pem"))]);

    let overridden = format!(
        "global\n    crt-base /etc/global\n\
         crt-store local\n\
         \x20   crt-base /etc/store\n\
         \x20   load crt \"/abs/a.pem\" alias \"a\"\n\
         \x20   load crt \"rel.pem\" alias \"b\"\n\
         {}",
        https(":443 ssl crt \"@local/a\" crt \"@local/b\"")
    );
    let (cfg, _) = ok(&overridden);
    assert_eq!(cfg.tls.certs, vec![CertRef::Path(PathBuf::from("/abs/a.pem")), CertRef::Path(PathBuf::from("/etc/store/rel.pem"))]);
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
    let src = format!("crt-store\n    load crt \"a.pem\" sctl \"a.sctl\"\n{}", https(":443 ssl crt \"@/a.pem\""));
    let d = fail(&src);
    assert!(has_error(&d, 2, "параметр \"sctl\" не переносится"), "{d:#?}");
}

#[test]
fn ocsp_issuer_and_ocsp_update_of_a_load_become_the_options_of_that_certificate() {
    let src = format!(
        "crt-store web\n    crt-base /etc/ssl\n    load crt \"a.pem\" ocsp \"a.der\" issuer \"ca.pem\" ocsp-update on alias \"a\"\n    \
         load crt \"b.pem\" ocsp \"b.pem.ocsp\" ocsp-update off alias \"b\"\n{}",
        https(":443 ssl crt \"@web/a\" crt \"@web/b\"")
    );
    let (cfg, _) = ok(&src);
    let [only] = cfg.tls.cert_options.as_slice() else { panic!("{:?}", cfg.tls.cert_options) };
    assert_eq!(only.cert, PathBuf::from("/etc/ssl/a.pem"));
    assert_eq!(only.ocsp, Some(PathBuf::from("/etc/ssl/a.der")));
    assert_eq!(only.issuer, Some(PathBuf::from("/etc/ssl/ca.pem")));
    assert!(only.ocsp_update);
}

#[test]
fn jwt_on_names_the_certificate_for_tokens_as_haproxy_does() {
    let src = format!(
        "global\n    crt-base /etc/ssl\ncrt-store web\n    load crt a.pem alias api jwt on\n    load crt b.pem jwt on\n    load crt c.pem jwt off\n\
         crt-store\n    load crt d.pem jwt on\n    load crt /e.pem alias e jwt on\n{}",
        https(":443 ssl crt \"@web/c.pem\"")
    );
    let (cfg, _) = ok(&src);
    let said: Vec<(&str, &str)> = cfg.tls.jwt_certs.iter().map(|(name, path)| (name.as_str(), path.to_str().unwrap())).collect();
    assert_eq!(said, [("/etc/ssl/d.pem", "/etc/ssl/d.pem"), ("@/e", "/e.pem"), ("@web/api", "/etc/ssl/a.pem"), ("@web/b.pem", "/etc/ssl/b.pem")]);
    let d = fail(&format!("crt-store\n    load crt a.pem jwt maybe\n{}", https(":443 ssl crt /c.pem")));
    assert!(has_error(&d, 2, "нужно on или off"), "{d:#?}");
}

#[test]
fn generate_dummy_off_is_the_default() {
    let src = format!("crt-store\n    load crt \"/a.pem\" jwt on generate-dummy off\n{}", https(":443 ssl crt \"@//a.pem\""));
    let (cfg, _) = ok(&src);
    assert!(cfg.tls.cert_options.is_empty());
    let d = fail(&format!("crt-store\n    load crt \"/a.pem\" ocsp-update yes\n{}", https(":443 ssl crt \"@//a.pem\"")));
    assert!(has_error(&d, 2, "нужно on или off"), "{d:#?}");
}

#[test]
fn every_load_option_that_is_not_carried_over_is_an_error_with_its_line() {
    for (option, says) in [("ips \"192.0.2.1\"", "только с acme"), ("bits 2048", "параметр \"bits\" не переносится")] {
        let src = format!("crt-store\n    load crt \"a.pem\" {option}\n{}", https(":443 ssl crt \"@/a.pem\""));
        let d = fail(&src);
        assert!(has_error(&d, 2, says), "{option}: {d:#?}");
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
fn an_acme_section_without_a_key_type_is_p384_as_in_haproxy() {
    let src = format!("acme LE\n    directory https://ca.example/dir\n{}", https(":443 ssl crt /etc/a.pem"));
    let (cfg, d) = ok(&src);
    assert_eq!(cfg.tls.acme_key_curve, uniproxy_config::model::AcmeKeyCurve::P384);
    assert!(d.iter().all(|x| !x.message.contains("P-384")), "no warning about the key: {d:#?}");
}

#[test]
fn profile_curve_account_key_and_map_are_carried_or_said_to_be_unneeded() {
    let src = format!(
        "acme LE\n\
         \x20   directory https://ca.example/dir\n\
         \x20   profile shortlived\n\
         \x20   keytype ECDSA\n\
         \x20   curves secp256r1\n\
         \x20   account-key /etc/acme/account.pem\n\
         \x20   map /etc/acme.map\n\
         {}",
        https(":443 ssl crt /etc/a.pem")
    );
    let (cfg, d) = ok(&src);
    assert_eq!(cfg.tls.acme_profile.as_deref(), Some("shortlived"));
    assert_eq!(cfg.tls.acme_key_curve, uniproxy_config::model::AcmeKeyCurve::P256);
    assert_eq!(cfg.tls.acme_account_key, Some(PathBuf::from("/etc/acme/account.pem")));
    assert!(has_warning(&d, 7, "map не переносится"), "{d:#?}");
    let (cfg, _) = ok(&format!("acme LE\n    directory https://ca.example/dir\n    curves P-384\n{}", https(":443 ssl crt /etc/a.pem")));
    assert_eq!(cfg.tls.acme_key_curve, uniproxy_config::model::AcmeKeyCurve::P384);
}

#[test]
fn acme_keywords_that_uniproxy_does_not_do_are_errors_with_their_line() {
    for (line, needle) in [
        ("challenge-ready none", "challenge-ready none не переносится"),
        ("keytype RSA", "keytype RSA не переносится"),
        ("curves P-999", "curves P-999 не переносится"),
        ("bits 2048", "bits не переносится"),
        ("reuse-key maybe", "reuse-key"),
        ("eab-mac-alg HS999", "eab-mac-alg HS999"),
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

#[test]
fn acme_eab_files_become_the_binding_of_the_tls_block() {
    let src = format!(
        "acme LE\n\
         \x20   directory https://ca.example/dir\n\
         \x20   eab-key-id /etc/acme/kid\n\
         \x20   eab-mac-key /etc/acme/mac\n\
         \x20   eab-mac-alg HS512\n\
         {}",
        https(":443 ssl crt /etc/a.pem")
    );
    let (cfg, _) = ok(&src);
    let eab = cfg.tls.acme_eab.expect("binding");
    assert_eq!(eab.key_id_file, PathBuf::from("/etc/acme/kid"));
    assert_eq!(eab.mac_key_file, PathBuf::from("/etc/acme/mac"));
    assert_eq!(eab.mac_alg, uniproxy_config::model::AcmeMacAlg::Hs512);
}

#[test]
fn acme_eab_without_its_mac_key_or_twice_is_an_error() {
    let d = fail(&format!("acme LE\n    directory https://ca.example/dir\n    eab-key-id kid\n{}", https(":443 ssl crt /etc/a.pem")));
    assert!(has_error(&d, 1, "нужны вместе"), "{d:#?}");
    let d = fail(&format!(
        "acme LE\n    directory https://ca.example/dir\n    eab-key-id /a\n    eab-key-id /b\n{}",
        https(":443 ssl crt /etc/a.pem")
    ));
    assert!(has_error(&d, 4, "задан дважды"), "{d:#?}");
}

#[test]
fn dns01_with_a_delay_is_carried_and_the_other_readiness_is_not() {
    let (cfg, _) = ok(&format!(
        "acme LE\n    directory https://ca.example/dir\n    challenge dns-01\n    challenge-ready delay\n    dns-delay 45s\n{}",
        https(":443 ssl crt /etc/a.pem")
    ));
    assert_eq!(cfg.tls.acme_challenge, uniproxy_config::model::AcmeChallengeType::Dns01);
    assert_eq!(cfg.tls.acme_dns_delay, Some(std::time::Duration::from_secs(45)));
    let d = fail(&format!("acme LE\n    directory https://ca.example/dir\n    challenge dns-01\n{}", https(":443 ssl crt /etc/a.pem")));
    assert!(has_error(&d, 1, "нужен challenge-ready cli или delay"), "{d:#?}");
    let d = fail(&format!("acme LE\n    directory https://ca.example/dir\n    challenge-ready delay\n{}", https(":443 ssl crt /etc/a.pem")));
    assert!(has_error(&d, 1, "только с challenge dns-01"), "{d:#?}");
}

#[test]
fn dns01_with_the_operators_signal_and_a_timeout_is_carried() {
    let (cfg, _) = ok(&format!(
        "acme LE\n    directory https://ca.example/dir\n    challenge dns-01\n    challenge-ready cli\n    dns-timeout 10m\n{}",
        https(":443 ssl crt /etc/a.pem")
    ));
    assert!(cfg.tls.acme_dns_cli);
    assert_eq!(cfg.tls.acme_dns_timeout, Some(std::time::Duration::from_secs(600)));
    assert_eq!(cfg.tls.acme_dns_delay, None);
    let d = fail(&format!("acme LE\n    directory https://ca.example/dir\n    challenge-ready cli\n{}", https(":443 ssl crt /etc/a.pem")));
    assert!(has_error(&d, 1, "только с challenge dns-01"), "{d:#?}");
}

#[test]
fn tls_alpn01_is_carried() {
    let (cfg, _) = ok(&format!("acme LE\n    directory https://ca.example/dir\n    challenge tls-alpn-01\n{}", https(":443 ssl crt /etc/a.pem")));
    assert_eq!(cfg.tls.acme_challenge, uniproxy_config::model::AcmeChallengeType::TlsAlpn01);
}

#[test]
fn two_acme_sections_become_named_sections_and_tls_keeps_none_of_them() {
    let src = format!(
        "acme LE\n    directory https://ca.example/dir\n    contact a@example.com\n\
         acme internal\n    directory https://ca.internal/dir\n    challenge dns-01\n    challenge-ready cli\n{}",
        https(":443 ssl crt /etc/a.pem")
    );
    let (cfg, _) = ok(&src);
    let names: Vec<&str> = cfg.acme.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["LE", "internal"]);
    assert_eq!(cfg.acme[0].section.email.as_deref(), Some("a@example.com"));
    assert_eq!(cfg.acme[1].section.ca.as_deref(), Some("https://ca.internal/dir"));
    assert!(cfg.tls.acme_ca.is_none());
}

#[test]
fn a_crt_store_acme_entry_becomes_a_tls_crt_store_entry_and_names_its_section() {
    let src = format!(
        "crt-store\n    load crt /etc/acme/shop.pem acme LE domains shop.example.com,www.shop.example.com alias shop generate-dummy on keytype ECDSA curves P-256\n\
         acme LE\n    directory https://ca.example/dir\n{}",
        https(":443 ssl crt /etc/a.pem")
    );
    let (cfg, _) = ok(&src);
    let e = &cfg.tls.crt_store[0];
    assert_eq!(e.alias.as_deref(), Some("shop"));
    assert_eq!(e.section, "LE");
    assert_eq!(e.domains, ["shop.example.com", "www.shop.example.com"]);
    assert!(e.generate_dummy);
    assert_eq!(e.key_curve, uniproxy_config::model::AcmeKeyCurve::P256);
    assert_eq!(cfg.acme[0].name, "LE", "a section that a store names is a named section");
}

#[test]
fn a_bind_that_names_an_acme_store_entry_gives_its_sites_that_section() {
    let src = format!(
        "crt-store\n    load crt /etc/acme/shop.pem acme LE domains shop.example.com alias shop\n\
         acme LE\n    directory https://ca.example/dir\n{}",
        https(":443 ssl crt @/shop")
    );
    let (cfg, _) = ok(&src);
    assert_eq!(site(&cfg, "a.example.com").tls, uniproxy_config::model::TlsMode::Auto { section: "LE".into() });
    assert_eq!(cfg.tls.crt_store[0].domains, ["shop.example.com"]);
}

#[test]
fn an_acme_certificate_beside_another_one_in_a_bind_is_an_error() {
    let store = "crt-store\n    load crt /etc/acme/shop.pem acme LE domains shop.example.com alias shop\n\
                 acme LE\n    directory https://ca.example/dir\n";
    let d = fail(&format!("{store}{}", https(":443 ssl crt @/shop crt /etc/b.pem")));
    assert!(d.iter().any(|x| x.message.contains("разделите фронтенд")), "{d:?}");
}

#[test]
fn provider_name_and_acme_vars_are_carried() {
    let (cfg, _) = ok(&format!(
        "acme LE\n    directory https://ca.example/dir\n    challenge dns-01\n    challenge-ready cli\n    provider-name ionos\n    acme-vars zone=example\n{}",
        https(":443 ssl crt /etc/a.pem")
    ));
    assert_eq!(cfg.tls.acme_provider_name.as_deref(), Some("ionos"));
    assert_eq!(cfg.tls.acme_vars.as_deref(), Some("zone=example"));
}

#[test]
fn acme_scheduler_off_is_carried_and_another_word_is_an_error() {
    let (cfg, _) = ok(&format!("global\n    acme.scheduler off\nacme LE\n    directory https://ca.example/dir\n{}", https(":443 ssl crt /etc/a.pem")));
    assert_eq!(cfg.tls.acme_scheduler, uniproxy_config::model::AcmeScheduler::Off);
    let d = fail(&format!("global\n    acme.scheduler sometimes\n{}", https(":443 ssl crt /etc/a.pem")));
    assert!(d.iter().any(|x| x.message.contains("acme.scheduler")), "{d:?}");
}

#[test]
fn reuse_key_is_carried() {
    let (cfg, _) = ok(&format!("acme LE\n    directory https://ca.example/dir\n    reuse-key on\n{}", https(":443 ssl crt /etc/a.pem")));
    assert!(cfg.tls.acme_reuse_key);
}

#[test]
fn ips_of_a_crt_store_acme_entry_are_carried() {
    let load = |options: &str| {
        format!("crt-store\n    load crt /etc/acme/a.pem acme LE {options}\nacme LE\n    directory https://ca.example/dir\n{}", https(":443 ssl crt /etc/a.pem"))
    };
    let (cfg, _) = ok(&load("domains a.example.com ips 192.0.2.1,2001:db8::1"));
    assert_eq!(cfg.tls.crt_store[0].ips, ["192.0.2.1", "2001:db8::1"].map(|ip| ip.parse::<std::net::IpAddr>().unwrap()));
    let (cfg, _) = ok(&load("ips 192.0.2.1"));
    assert!(cfg.tls.crt_store[0].domains.is_empty() && cfg.tls.crt_store[0].cert_name() == "192.0.2.1");
    assert!(has_error(&fail(&load("ips a.example.com")), 2, "не IP-адрес"));
}

#[test]
fn rsa_in_a_crt_store_acme_entry_is_an_error_with_its_line() {
    let src = format!(
        "crt-store\n    load crt /etc/acme/a.pem acme LE domains a.example.com keytype RSA generate-dummy on\n\
         acme LE\n    directory https://ca.example/dir\n{}",
        https(":443 ssl crt /etc/a.pem")
    );
    assert!(has_error(&fail(&src), 2, "RSA"));
}

#[test]
fn challenge_ready_dns_with_a_timeout_is_carried_as_the_dns_check() {
    let (cfg, _) = ok(&format!(
        "acme LE\n    directory https://ca.example/dir\n    challenge dns-01\n    challenge-ready dns\n    dns-timeout 5m\n\
         resolvers default\n    nameserver ns1 10.0.0.2:53\n{}",
        https(":443 ssl crt /etc/a.pem")
    ));
    assert!(cfg.tls.acme_dns_check);
    assert_eq!(cfg.tls.acme_dns_timeout, Some(std::time::Duration::from_secs(300)));
    assert_eq!(cfg.dns.main.servers, Some(vec!["10.0.0.2:53".parse().unwrap()]), "who is asked for the TXT record");
    let d = fail(&format!(
        "acme LE\n    directory https://ca.example/dir\n    challenge dns-01\n    challenge-ready dns\n{}",
        https(":443 ssl crt /etc/a.pem")
    ));
    assert!(has_error(&d, 1, "resolvers default"), "{d:?}");
    let d = fail(&format!("acme LE\n    directory https://ca.example/dir\n    challenge-ready dns\n{}", https(":443 ssl crt /etc/a.pem")));
    assert!(d.iter().any(|x| x.message.contains("challenge-ready")), "{d:?}");
}

/// Sections that keep their names are directories of UniProxy.
#[test]
fn the_name_of_an_acme_section_is_a_plain_word() {
    let acme = |name: &str| format!("acme {name}\n    directory https://ca.example/dir\n    contact mailto:a@example.com\n");
    let site = "frontend web\n    bind :80\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:80\n";
    let long = "a".repeat(33);
    for name in ["my.ca", "my:ca", "default", "-ca", long.as_str()] {
        let d = crate::common::fail(&format!("{}{}{site}", acme("one"), acme(name)));
        assert!(crate::common::has_error(&d, 4, "acme"), "{name}: {d:#?}");
        // The only one is a part of `tls` and needs no name.
        crate::common::ok(&format!("{}{site}", acme(name)));
    }
    let (cfg, _) = crate::common::ok(&format!("{}{}{site}", acme("one"), acme("null")));
    assert_eq!(cfg.acme.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["one", "null"]);
}

/// A number without a unit is seconds.
#[test]
fn the_wait_for_a_record_may_have_no_unit() {
    let src = "acme one\n    directory https://ca.example/dir\n    challenge dns-01\n    challenge-ready delay\n    dns-delay 45\nfrontend web\n    bind :80\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:80\n";
    let yaml = crate::common::conv(src).yaml.unwrap();
    assert!(yaml.contains("acme_dns_delay: \"45s\""), "{yaml}");
}
