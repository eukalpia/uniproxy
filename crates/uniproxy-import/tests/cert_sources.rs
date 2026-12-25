//! Certificate sources of `bind`: a directory, several `crt`, and `crt-list`. `crt` becomes
//! `tls.certs`, the set that the sites of the frontend are served from (their `tls` is `auto`);
//! `crt-list` becomes `tls.crt_lists`, which UniProxy reads itself.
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
    assert_eq!(site(&cfg, "a.example.com").tls, TlsMode::Auto { section: "default".into() });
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

/// A `crt-list` is not read by the importer: UniProxy reads its lines, with their options and SNI
/// filters, at start and at every reload. The file is named in `tls.crt_lists`, and the sites are
/// `auto`, as they are with `tls.certs`.
#[test]
fn crt_list_becomes_tls_crt_lists_and_its_lines_are_not_read_here() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("import-crtlist-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("list.txt"), "# the set\n/etc/a.pem [alpn h2] a.example.com\n/etc/b.pem *.example.com !x.example.com\n").unwrap();
    let c = convert(&https(":443 ssl crt-list list.txt"), "haproxy.cfg", Some(&dir));
    let yaml = c.yaml.expect("no errors expected");
    let cfg = uniproxy_config::from_yaml(&yaml, "x.yaml").unwrap();
    assert_eq!(cfg.tls.crt_lists, vec![PathBuf::from("list.txt")]);
    assert!(cfg.tls.certs.is_empty(), "the lines are not in tls.certs");
    assert!(cfg.sites.iter().all(|s| s.tls == TlsMode::Auto { section: "default".into() }), "{:#?}", cfg.sites);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `crt` beside a `crt-list` serves its own names, and it is the certificate of strangers only when
/// it comes first: otherwise that is the first line of the list, as in HAProxy.
#[test]
fn a_crt_beside_a_crt_list_is_in_the_set_and_the_first_of_them_is_for_strangers() {
    let a = CertRef::Path(PathBuf::from("/etc/a.pem"));
    for (bind, default) in [
        (":443 ssl crt /etc/a.pem crt-list /etc/web.list", Some(a.clone())),
        (":443 ssl crt-list /etc/web.list crt /etc/a.pem", None),
        (":443 ssl crt-list /etc/web.list default-crt /etc/a.pem", Some(a.clone())),
    ] {
        let (cfg, _) = ok(&https(bind));
        assert_eq!(cfg.tls.crt_lists, vec![PathBuf::from("/etc/web.list")], "{bind}");
        assert_eq!(cfg.tls.certs, vec![a.clone()], "{bind}");
        assert_eq!(cfg.tls.default_cert, default, "{bind}");
        assert_eq!(site(&cfg, "a.example.com").tls, TlsMode::Auto { section: "default".into() }, "{bind}");
    }
}

/// `crt-list` and `strict-sni` on a TCP listener are the listener's `tls.crt_lists` and
/// `tls.strict_sni`: the lines are read by UniProxy for it as for HTTPS.
#[test]
fn crt_list_on_a_tcp_listener_is_the_listener_setting() {
    let src = "frontend pg\n    bind :5432 ssl crt-list list.txt strict-sni\n    mode tcp\n    default_backend db\n\
               backend db\n    mode tcp\n    server s1 10.0.0.1:5432\n";
    let cfg = ok(src).0;
    let tls = cfg.tcp[0].tls.as_ref().expect("tls");
    assert_eq!(tls.crt_lists, vec![PathBuf::from("list.txt")]);
    assert!(tls.strict_sni);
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

/// `strict-sni` on a bind line is `tls.strict_sni`: a name without a certificate, and a client
/// without a name, get none (HAProxy: the default certificate is not used).
#[test]
fn strict_sni_on_a_bind_line_is_the_listener_setting() {
    let src = https(":443 ssl crt /etc/a.pem strict-sni");
    let cfg = ok(&src).0;
    assert!(cfg.tls.strict_sni);
    assert!(!ok(&https(":443 ssl crt /etc/a.pem")).0.tls.strict_sni);
}

/// A bad line of a `crt-list` that the importer can read is an import error with its line number,
/// not a surprise at the start.
#[test]
fn a_bad_line_of_a_crt_list_is_an_import_error_with_its_line() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("import-crtlist-badline-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("list.txt"), "a.pem a.test\nb.pem [ocsp-update on] b.test\n").unwrap();
    let c = convert(&https(":443 ssl crt-list list.txt"), "haproxy.cfg", Some(&dir));
    let errors: Vec<_> = c.diagnostics.iter().filter(|d| d.severity == Severity::Error).collect();
    assert!(
        errors.iter().any(|d| d.message.contains("строка 2") && d.message.contains("ocsp-update")),
        "{errors:#?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `crt-base`, a relative name in a list would be another file in HAProxy, and UniProxy reads it
/// from the configuration's directory: refused at import.
#[test]
fn a_relative_name_in_a_crt_list_is_refused_when_crt_base_is_set() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("import-crtlist-base-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("list.txt"), "a.pem a.test\n/etc/b.pem b.test\n").unwrap();
    let src = format!("global\n    crt-base /etc/store\n{}", https(":443 ssl crt-list list.txt"));
    let c = convert(&src, "haproxy.cfg", Some(&dir));
    let errors: Vec<_> = c.diagnostics.iter().filter(|d| d.severity == Severity::Error).collect();
    assert!(errors.iter().any(|d| d.message.contains("строка 1") && d.message.contains("crt-base")), "{errors:#?}");
    let _ = std::fs::remove_dir_all(&dir);
}

