//! `strict-sni`, `no-strict-sni` and `default-crt` of `bind` lines, and the implicit default:
//! HAProxy gives clients with no matching name the frontend's `default-crt`, else its first
//! `crt`, and nothing under `strict-sni`: `tls.default_cert`, or none.
use uniproxy_config::model::CertRef;
use crate::common;
use common::*;
use std::path::PathBuf;
use uniproxy_import::Severity;

/// An HTTPS frontend with the given `bind` line and one route, a plain :80 frontend for the
/// same route (an `auto` site needs HTTP), and a backend behind them.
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
fn the_first_crt_is_the_default_certificate_as_in_haproxy() {
    let (cfg, _) = ok(&https(":443 ssl crt /etc/a.pem crt /etc/b.pem"));
    assert_eq!(cfg.tls.default_cert, Some(CertRef::Path(PathBuf::from("/etc/a.pem"))));
}

#[test]
fn default_crt_is_the_default_certificate_and_is_served_with_the_others() {
    let (cfg, _) = ok(&https(":443 ssl crt /etc/a.pem default-crt /etc/d.pem"));
    assert_eq!(cfg.tls.default_cert, Some(CertRef::Path(PathBuf::from("/etc/d.pem"))));
    assert!(cfg.tls.certs.contains(&CertRef::Path(PathBuf::from("/etc/d.pem"))), "{:?}", cfg.tls.certs);
}

#[test]
fn strict_sni_refuses_unknown_names_and_has_no_default_certificate() {
    let (cfg, _) = ok(&https(":443 ssl strict-sni crt /etc/a.pem"));
    assert_eq!(cfg.tls.default_cert, None);
}

#[test]
fn strict_sni_with_default_crt_warns_and_the_default_is_dropped() {
    let (cfg, d) = ok(&https(":443 ssl strict-sni crt /etc/a.pem default-crt /etc/d.pem"));
    assert_eq!(cfg.tls.default_cert, None);
    assert!(has(&d, Severity::Warning, 2, "default-crt /etc/d.pem и strict-sni вместе"), "{d:#?}");
}

#[test]
fn no_strict_sni_keeps_the_default() {
    let (cfg, _) = ok(&https(":443 ssl no-strict-sni crt /etc/a.pem"));
    assert_eq!(cfg.tls.default_cert, Some(CertRef::Path(PathBuf::from("/etc/a.pem"))));
}

#[test]
fn strict_sni_on_a_plain_bind_is_an_error_at_its_line() {
    let d = fail(&https(":80 strict-sni"));
    assert!(has_error(&d, 2, "strict-sni без ssl не действует"), "{d:#?}");
}

#[test]
fn two_frontends_that_disagree_about_strict_sni_are_an_error() {
    let src = format!(
        "{}frontend other\n\
         \x20   bind :443 ssl crt /etc/a.pem no-strict-sni\n\
         \x20   mode http\n\
         \x20   default_backend app\n",
        https(":443 ssl strict-sni crt /etc/a.pem")
    );
    let d = fail(&src);
    assert!(d.iter().any(|x| x.severity == Severity::Error && x.message.contains("strict-sni различается")), "{d:#?}");
}

#[test]
fn two_frontends_with_other_default_certificates_keep_the_first_and_warn() {
    let src = format!(
        "{}frontend other\n\
         \x20   bind :443 ssl crt /etc/b.pem\n\
         \x20   mode http\n\
         \x20   default_backend app\n",
        https(":443 ssl crt /etc/a.pem")
    );
    let (cfg, d) = ok(&src);
    assert_eq!(cfg.tls.default_cert, Some(CertRef::Path(PathBuf::from("/etc/a.pem"))));
    assert!(d.iter().any(|x| x.severity == Severity::Warning && x.message.contains("сертификат по умолчанию этого фронтенда не используется")), "{d:#?}");
}
