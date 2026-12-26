//! `ciphers`, `ciphersuites`, `curves` and the versions of TLS, of a line of its own and of the
//! defaults, and the files of a server.
use crate::common::*;
use uniproxy_config::model::{BackendTls, CipherOrder, TlsPolicy, TlsVersion};

const RSA_128: &str = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
const RSA_256: &str = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
const RSA_CHACHA: &str = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256";
const ECDSA_128: &str = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
const ECDSA_256: &str = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
const ECDSA_CHACHA: &str = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256";

/// One site over TLS with these lines in `global` and these words on the `bind` and `server` lines.
fn conf(global: &str, bind: &str, server: &str) -> String {
    format!(
        "global\n    {global}\nfrontend web\n    bind :443 ssl crt /etc/a.pem {bind}\n    mode http\n    acl h hdr(host) -i a.example.com\n    \
         use_backend app if h\nbackend app\n    mode http\n    server s1 10.0.0.1:8443 ssl verify none {server}\n"
    )
}

fn policy(global: &str, bind: &str) -> TlsPolicy {
    ok(&conf(global, bind, "")).0.tls.policy
}

fn server(global: &str, server: &str) -> BackendTls {
    only_proxy(&ok(&conf(global, "", server)).0, "a.example.com").backend_tls.clone()
}

/// The suites of TLS 1.2 that a cipher list names, in its order.
fn named(list: &str) -> Vec<String> {
    let all = policy("nbthread 2", &format!("ciphers {list}")).cipher_suites;
    all.into_iter().filter(|s| s.contains("_WITH_")).collect()
}

#[test]
fn cipher_lists_are_read_as_openssl_reads_them() {
    assert_eq!(named("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384"), [RSA_128, RSA_256], "names keep their order");
    assert_eq!(named("ECDHE+CHACHA20:ECDHE+AESGCM+aRSA").len(), 4);
    assert_eq!(named("ECDHE+CHACHA20:aRSA+AESGCM")[..2], [ECDSA_CHACHA, RSA_CHACHA]);
    assert_eq!(named("HIGH:!aNULL:!MD5:!aECDSA").len(), 3, "what is not there cannot be taken out");
    assert_eq!(named("ALL:!AES256:!CHACHA20:@SECLEVEL=2"), [ECDSA_128, RSA_128]);
    assert_eq!(named("!AES256:HIGH:-CHACHA20"), [ECDSA_128, RSA_128], "! is for good, before the word as well");
    assert_eq!(named("AES256:CHACHA20:-AES256:AES256:!aRSA"), [ECDSA_CHACHA, ECDSA_256], "- is not");
    assert_eq!(named("aRSA:+AES256").last().unwrap(), RSA_256, "+ puts them last");
}

#[test]
fn what_this_build_lacks_is_told_and_nothing_left_is_an_error() {
    let (_, d) = ok(&conf("nbthread 2", "ciphers DHE+AESGCM:AES128:!RC4", ""));
    assert!(has_warning(&d, 4, "DHE+AESGCM") && !has_warning(&d, 4, "RC4"), "{d:#?}");
    for list in ["ciphers DHE+AESGCM", "ciphers TLS_AES_128_GCM_SHA256", "ciphers AES128:!ALL", "ciphersuites AES128", "curves secp521r1"] {
        let d = fail(&conf("nbthread 2", list, ""));
        assert!(has_error(&d, 4, "не осталось"), "{list}: {d:#?}");
    }
}

/// A list that a line has of its own is not made wider by anything.
#[test]
fn a_line_has_its_own_lists_or_the_default_ones() {
    let global = "ssl-default-bind-ciphers AES256\n    ssl-default-bind-curves P-256\n    ssl-default-bind-options ssl-min-ver TLSv1.3";
    let p = policy(global, "");
    assert_eq!((p.min_version, p.curves.as_slice()), (TlsVersion::Tls13, ["P-256".to_owned()].as_slice()));
    assert!(p.cipher_suites.contains(&RSA_256.to_owned()) && !p.cipher_suites.contains(&RSA_128.to_owned()));
    let p = policy(global, "ciphers aRSA+AES128 ciphersuites TLS_AES_128_GCM_SHA256 curves X25519 ssl-min-ver TLSv1.2");
    assert_eq!(p.cipher_suites, ["TLS_AES_128_GCM_SHA256", RSA_128]);
    assert_eq!((p.min_version, p.curves.as_slice()), (TlsVersion::Tls12, ["X25519".to_owned()].as_slice()));
}

/// The order of the administrator is kept to, unless the client's is wanted.
#[test]
fn a_list_is_in_the_order_of_the_server() {
    assert_eq!(policy("nbthread 2", "").cipher_order, CipherOrder::Client, "no list, no order");
    assert_eq!(policy("nbthread 2", "ciphers aRSA").cipher_order, CipherOrder::Server);
    assert_eq!(policy("nbthread 2", "ciphers aRSA prefer-client-ciphers").cipher_order, CipherOrder::Client);
    assert_eq!(policy("ssl-default-bind-options prefer-client-ciphers", "ciphers aRSA").cipher_order, CipherOrder::Client);
}

#[test]
fn versions_turned_off_do_not_count_beside_a_lowest_or_highest_one() {
    let versions = |bind| {
        let p = policy("nbthread 2", bind);
        (p.min_version, p.max_version)
    };
    assert_eq!(versions("no-tlsv12"), (TlsVersion::Tls13, TlsVersion::Tls13));
    assert_eq!(versions("no-tlsv13 ssl-min-ver TLSv1.2"), (TlsVersion::Tls12, TlsVersion::Tls13), "as in HAProxy");
    let (_, d) = ok(&conf("nbthread 2", "no-tlsv13 ssl-min-ver TLSv1.2", ""));
    assert!(has_warning(&d, 4, "no-tlsv13"), "{d:#?}");
    for none in ["no-tlsv12 no-tlsv13", "ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.2"] {
        assert!(has_error(&fail(&conf("nbthread 2", none, "")), 4, "ни одной версии"), "{none}");
    }
}

#[test]
fn settings_of_tls_without_ssl_are_an_error() {
    for word in ["ciphers aRSA", "curves X25519", "prefer-client-ciphers", "ssl-min-ver TLSv1.3"] {
        let d = fail(&format!("frontend web\n    bind :80 {word}\n    mode http\n    http-request deny\n"));
        assert!(has_error(&d, 2, "без ssl"), "{word}: {d:#?}");
    }
}

/// Listeners of TCP have a policy each: one without lists gets all that there is, not those of the
/// top-level block.
#[test]
fn a_tcp_listener_is_not_narrowed_by_the_lists_of_the_sites() {
    let tcp = "frontend db\n    bind :5432 ssl crt /etc/db.pem\n    mode tcp\n    default_backend pg\nbackend pg\n    mode tcp\n    server p1 10.0.0.2:5432\n";
    let (cfg, _) = ok(&format!("{}{tcp}", conf("nbthread 2", "ciphers aRSA+AES128 curves X25519", "")));
    assert_eq!(cfg.tls.policy.curves, ["X25519"]);
    let own = &cfg.tcp[0].tls.as_ref().unwrap().policy;
    assert_eq!((own.cipher_suites.len(), own.curves.len(), own.cipher_order), (9, 3, CipherOrder::Client));
}

#[test]
fn a_server_has_its_own_lists_versions_and_files() {
    let global = "ca-base /etc/ca\n    crt-base /etc/crt\n    ssl-default-server-ciphers AES256\n    ssl-default-server-options no-tls-tickets";
    let t = server(global, "");
    assert!(t.cipher_suites.contains(&ECDSA_256.to_owned()) && !t.cipher_suites.contains(&RSA_128.to_owned()));
    assert!(!t.session_reuse && t.cert.is_none());
    let t = server(global, "ciphers aRSA+AES128 ciphersuites TLS_AES_128_GCM_SHA256 curves P-384 ssl-max-ver TLSv1.2 tls-tickets crt client.pem");
    assert_eq!(t.cipher_suites, ["TLS_AES_128_GCM_SHA256", RSA_128]);
    assert_eq!((t.curves.as_slice(), t.max_version, t.session_reuse), (["P-384".to_owned()].as_slice(), TlsVersion::Tls12, true));
    let file = Some(std::path::PathBuf::from("/etc/crt/client.pem"));
    assert_eq!((t.cert, t.key), (file.clone(), file), "the key is in the same file");
    assert!(!server("nbthread 2", "no-ssl-reuse tls-tickets").session_reuse, "either turns them off");

    let checked = conf(global, "", "crl-file revoked.pem ca-file own.pem").replace("verify none", "verify required");
    let t = only_proxy(&ok(&checked).0, "a.example.com").backend_tls.clone();
    assert_eq!((t.ca, t.crl), (Some("/etc/ca/own.pem".into()), Some("/etc/ca/revoked.pem".into())));
}

#[test]
fn the_certificate_of_a_server_may_be_one_of_a_store() {
    let store = "crt-store keys\n    crt-base /etc/store\n    load crt client.pem key /etc/keys/client.key alias me\n";
    let t = only_proxy(&ok(&format!("{store}{}", conf("nbthread 2", "", "crt @keys/me"))).0, "a.example.com").backend_tls.clone();
    assert_eq!((t.cert, t.key), (Some("/etc/store/client.pem".into()), Some("/etc/keys/client.key".into())));
    let d = fail(&format!("{store}{}", conf("nbthread 2", "", "crt @keys/other")));
    assert!(d.iter().any(|d| d.message.contains("@keys/other")), "{d:#?}");
}

#[test]
fn sigalgs_of_a_bind_and_of_a_server_are_their_lists() {
    let (cfg, _) = ok(&conf("nbthread 2", "sigalgs ECDSA+SHA256:RSA-PSS+SHA256 client-sigalgs ECDSA+SHA384", ""));
    assert_eq!(cfg.tls.policy.sigalgs, ["ECDSA+SHA256", "RSA-PSS+SHA256"], "the order is kept");
    assert_eq!(cfg.tls.policy.client_sigalgs, ["ECDSA+SHA384"]);
    let s = server("nbthread 2", "sigalgs ecdsa+sha384 client-sigalgs ECDSA+SHA256");
    assert_eq!((s.sigalgs.clone(), s.client_sigalgs.clone()), (vec!["ecdsa+sha384".to_string()], vec!["ECDSA+SHA256".to_string()]));
}

#[test]
fn a_sigalg_name_rustls_cannot_use_is_an_error_with_its_line() {
    let d = fail(&conf("nbthread 2", "sigalgs ECDSA+SHA512", ""));
    assert!(has_error(&d, 4, "ECDSA+SHA512") && has_error(&d, 4, "есть ECDSA+SHA256"), "{d:#?}");
    let d = fail(&conf("nbthread 2", "", "sigalgs ed448"));
    assert!(d.iter().any(|x| x.message.contains("ed448")), "{d:#?}");
}

#[test]
fn a_sigalg_that_only_openssl_has_is_left_out_with_a_warning() {
    let (cfg, notes) = ok(&conf("nbthread 2", "sigalgs ECDSA+SHA256:ECDSA+SHA512:RSA+SHA1", ""));
    assert_eq!(cfg.tls.policy.sigalgs, ["ECDSA+SHA256"]);
    assert!(notes.iter().any(|d| d.line == 4 && d.message.contains("ECDSA+SHA512, RSA+SHA1")), "{notes:#?}");
    let d = fail(&conf("nbthread 2", "sigalgs ECDSA+SHA256:NOPE", ""));
    assert!(has_error(&d, 4, "NOPE"), "{d:#?}");
}

#[test]
fn sigalgs_in_the_defaults_apply_to_a_bind_and_a_server_without_their_own() {
    let global = "ssl-default-bind-sigalgs ECDSA+SHA256\n    ssl-default-bind-client-sigalgs RSA+SHA256\n    ssl-default-server-sigalgs ED25519\n    ssl-default-server-client-sigalgs ECDSA+SHA384";
    let (cfg, _) = ok(&conf(global, "", ""));
    assert_eq!(cfg.tls.policy.sigalgs, ["ECDSA+SHA256"]);
    assert_eq!(cfg.tls.policy.client_sigalgs, ["RSA+SHA256"]);
    let s = server(global, "");
    assert_eq!(s.sigalgs, ["ED25519"]);
    assert_eq!(s.client_sigalgs, ["ECDSA+SHA384"]);
    let (cfg, _) = ok(&conf(global, "sigalgs ED25519", ""));
    assert_eq!(cfg.tls.policy.sigalgs, ["ED25519"], "a bind line says its own");
}

/// A TCP listener without lists of its own has all that there is, and not those of the top level.
#[test]
fn a_tcp_listener_without_signature_lists_has_them_all() {
    let src = "frontend web\n    bind :443 ssl crt /a.pem sigalgs ECDSA+SHA256 client-sigalgs ECDSA+SHA384\n    mode http\n    default_backend app\n\
               backend app\n    mode http\n    server s1 10.0.0.1:80\n\
               listen db\n    bind :5432 ssl crt /b.pem\n    mode tcp\n    server d1 10.0.0.2:5432\n";
    let (cfg, _) = ok(src);
    assert_eq!((cfg.tls.policy.sigalgs.len(), cfg.tls.policy.client_sigalgs.len()), (1, 1));
    let of_tcp = &cfg.tcp[0].tls.as_ref().unwrap().policy;
    assert!(of_tcp.sigalgs.len() > 3 && of_tcp.sigalgs == of_tcp.client_sigalgs, "{of_tcp:?}");
}
