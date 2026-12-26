//! Certificate files as HAProxy loads them: a crt-store entry whose key is another file, the
//! CRL of a `bind` (`crl-file`), and the load options of `ssl-load-extra-*`. Those that would
//! change which certificate or chain a client gets are errors with their line; the rest converts.
use crate::common;
use common::*;
use std::path::PathBuf;
use uniproxy_config::model::{CertRef, TlsMode};

/// An HTTPS frontend with `bind` and the same route on :80 (an `auto` site needs HTTP).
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
fn a_crt_store_key_elsewhere_is_a_site_certificate_with_its_key() {
    let src = format!("crt-store\n    load crt \"/etc/a.pem\" key \"/etc/keys/a.key\" alias \"a\"\n{}", https(":443 ssl crt \"@/a\""));
    let (cfg, _) = ok(&src);
    assert_eq!(
        site(&cfg, "a.example.com").tls,
        TlsMode::Manual { cert: "/etc/a.pem".into(), key: "/etc/keys/a.key".into() }
    );
}

#[test]
fn a_crt_store_key_elsewhere_in_a_set_is_a_pair_of_tls_certs() {
    let src = format!(
        "crt-store\n    key-base /etc/keys\n    load crt \"/etc/a.pem\" key \"a.key\" alias \"a\"\n    load crt \"/etc/b.pem\" alias \"b\"\n{}",
        https(":443 ssl crt \"@/a\" crt \"@/b\"")
    );
    let (cfg, _) = ok(&src);
    assert_eq!(
        cfg.tls.certs,
        vec![
            CertRef::Pair { cert: "/etc/a.pem".into(), key: "/etc/keys/a.key".into() },
            CertRef::Path("/etc/b.pem".into()),
        ]
    );
}

#[test]
fn a_default_crt_with_its_key_elsewhere_stays_the_default() {
    let store = "crt-store\n    load crt \"/etc/b.pem\" key \"/etc/keys/b.key\" alias \"b\"\n";
    let pair = CertRef::Pair { cert: "/etc/b.pem".into(), key: "/etc/keys/b.key".into() };
    let (cfg, _) = ok(&format!("{store}{}", https(":443 ssl crt /etc/a.pem default-crt \"@/b\"")));
    assert_eq!(cfg.tls.default_cert, Some(pair.clone()));
    assert_eq!(cfg.tls.certs, vec![CertRef::Path("/etc/a.pem".into()), pair]);
    let (cfg, _) = ok(&format!(
        "{store}frontend l4\n mode tcp\n bind :993 ssl crt /etc/a.pem default-crt \"@/b\"\n default_backend m\nbackend m\n mode tcp\n server s1 10.0.0.1:143\n"
    ));
    let tls = cfg.tcp[0].tls.as_ref().unwrap();
    assert_eq!((tls.cert.clone(), tls.key.clone()), (Some("/etc/b.pem".into()), Some("/etc/keys/b.key".into())));
    assert_eq!(tls.certs, vec![CertRef::Path("/etc/a.pem".into())]);
}

#[test]
fn the_convention_key_next_to_the_file_is_not_a_pair() {
    let src = format!("crt-store\n    load crt \"/etc/a.pem\" key \"/etc/a.pem.key\" alias \"a\"\n{}", https(":443 ssl crt \"@/a\" crt \"/etc/b.pem\""));
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.tls.certs, vec![CertRef::Path("/etc/a.pem".into()), CertRef::Path("/etc/b.pem".into())]);
}

#[test]
fn crl_file_becomes_the_crl_of_the_client_check() {
    let src = "defaults\n\x20   mode http\n\
               frontend web\n\
               \x20   bind :8443 ssl crt /etc/a.pem ca-file /etc/ca.pem verify required crl-file /etc/crl.pem\n\
               \x20   default_backend app\n\
               backend app\n\
               \x20   server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let auth = cfg.sites.iter().find_map(|s| s.client_auth.as_ref()).expect("client_auth");
    assert_eq!(auth.crl, Some(PathBuf::from("/etc/crl.pem")));
}

#[test]
fn crl_file_without_verify_is_a_warning_and_not_an_error() {
    let (_, d) = ok("frontend web\n    bind :8443 ssl crt /etc/a.pem crl-file /etc/crl.pem\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n");
    assert!(has_warning(&d, 2, "crl-file без verify"), "{d:#?}");
}

#[test]
fn issuers_chain_path_is_the_directory_of_the_chains() {
    let src = |line: &str| format!("global\n    {line}\n{}", https(":443 ssl crt /etc/a.pem"));
    let (cfg, _) = ok(&src("issuers-chain-path /etc/chains"));
    assert_eq!(cfg.tls.issuers.as_deref(), Some(std::path::Path::new("/etc/chains")));
    assert!(has_error(&fail(&src("issuers-chain-path")), 2, "нужен один каталог"));
}

#[test]
fn ssl_load_extra_del_ext_sets_key_del_ext_of_the_global_tls() {
    let src = format!("global\n    ssl-load-extra-del-ext\n{}", https(":443 ssl crt /etc/a.pem"));
    let (cfg, d) = ok(&src);
    assert!(!d.iter().any(|x| x.line == 2), "{d:#?}");
    assert!(cfg.tls.key_del_ext);
}

#[test]
fn ssl_load_extra_del_ext_with_an_argument_is_an_error_with_its_line() {
    let src = format!("global\n    ssl-load-extra-del-ext yes\n{}", https(":443 ssl crt /etc/a.pem"));
    let d = fail(&src);
    assert!(has_error(&d, 2, "без аргументов"), "{d:#?}");
}

#[test]
fn ssl_load_extra_files_all_ocsp_and_issuer_convert_silently_and_sctl_warns() {
    let plain = format!("global\n    ssl-load-extra-files all\n{}", https(":443 ssl crt /etc/a.pem"));
    let (_, d) = ok(&plain);
    assert!(!d.iter().any(|x| x.line == 2), "{d:#?}");
    // `.ocsp` beside a certificate is read and stapled: no warning. `sctl` is not read: a warning.
    let ocsp = format!("global\n    ssl-load-extra-files ocsp issuer\n{}", https(":443 ssl crt /etc/a.pem"));
    let (_, d) = ok(&ocsp);
    assert!(!d.iter().any(|x| x.line == 2), "{d:#?}");
    let sct = format!("global\n    ssl-load-extra-files sctl\n{}", https(":443 ssl crt /etc/a.pem"));
    let (_, d) = ok(&sct);
    assert!(has_warning(&d, 2, "SCT не делается"), "{d:#?}");
    let bad = format!("global\n    ssl-load-extra-files nope\n{}", https(":443 ssl crt /etc/a.pem"));
    assert!(has_error(&fail(&bad), 2, "\"nope\" неизвестен"));
}
