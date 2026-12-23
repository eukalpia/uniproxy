//! Certificate sources of `bind`: a directory, several `crt`, and `crt-list`. They become
//! `tls.certs`, the set that the sites of the frontend are served from (their `tls` is `auto`).
//! A `crt-list` line with an SNI filter, a `*` or options is an error with its line number.
use uniproxy_config::model::CertRef;
use crate::common;
use common::*;
use std::path::PathBuf;
use uniproxy_config::model::TlsMode;
use uniproxy_import::{Severity, convert};

/// The HTTPS frontend with `bind`, and the same routes on :80: an `auto` site needs HTTP for ACME.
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
fn a_certificate_directory_becomes_the_set_and_the_site_is_auto() {
    let (cfg, _) = ok(&https(":443 ssl crt /etc/haproxy/certs/"));
    assert_eq!(cfg.tls.certs, vec![CertRef::Path(PathBuf::from("/etc/haproxy/certs/"))]);
    assert_eq!(site(&cfg, "a.example.com").tls, TlsMode::Auto);
}

#[test]
fn several_crt_entries_are_the_set_in_their_order() {
    let (cfg, _) = ok(&https(":443 ssl crt /etc/a.pem crt /etc/b.pem"));
    assert_eq!(cfg.tls.certs, vec![CertRef::Path(PathBuf::from("/etc/a.pem")), CertRef::Path(PathBuf::from("/etc/b.pem"))]);
}

#[test]
fn a_single_crt_file_stays_the_site_certificate() {
    let (cfg, _) = ok(&https(":443 ssl crt /etc/a.pem"));
    assert!(cfg.tls.certs.is_empty());
    assert!(matches!(site(&cfg, "a.example.com").tls, TlsMode::Manual { .. }));
}

#[test]
fn crt_list_plain_lines_become_the_set() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("import-crtlist-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("list.txt"), "# the set\n/etc/a.pem\n\n/etc/b.pem\n").unwrap();
    let c = convert(&https(":443 ssl crt-list list.txt"), "haproxy.cfg", Some(&dir));
    let yaml = c.yaml.expect("no errors expected");
    let cfg = uniproxy_config::from_yaml(&yaml, "x.yaml").unwrap();
    assert_eq!(cfg.tls.certs, vec![CertRef::Path(PathBuf::from("/etc/a.pem")), CertRef::Path(PathBuf::from("/etc/b.pem"))]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_crt_list_line_with_an_sni_filter_is_an_error_with_its_line() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("import-crtlist-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("list.txt"), "/etc/a.pem\n/etc/b.pem *.example.com\n").unwrap();
    let c = convert(&https(":443 ssl crt-list list.txt"), "haproxy.cfg", Some(&dir));
    assert!(c.yaml.is_none());
    let errors: Vec<_> = c.diagnostics.iter().filter(|d| d.severity == Severity::Error).collect();
    assert!(
        errors.iter().any(|d| d.message.contains("строка 2") && d.message.contains("list.txt")),
        "{errors:#?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_crt_list_line_with_options_is_an_error() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("import-crtlist-opt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("list.txt"), "/etc/a.pem [alpn h2]\n").unwrap();
    let c = convert(&https(":443 ssl crt-list list.txt"), "haproxy.cfg", Some(&dir));
    assert!(c.yaml.is_none(), "options in brackets cannot be carried over");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn frontends_with_different_sets_are_an_error() {
    let src = format!(
        "{}\nfrontend other\n\x20   bind :8443 ssl crt /etc/other/\n\x20   mode http\n\x20   acl h hdr(host) -i b.example.com\n\x20   use_backend app if h\n",
        https(":443 ssl crt /etc/haproxy/certs/")
    );
    let d = fail(&src);
    assert!(d.iter().any(|x| x.message.contains("наборы сертификатов")), "{d:#?}");
}
