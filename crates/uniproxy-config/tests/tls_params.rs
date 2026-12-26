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
    assert_eq!(c.tls.policy.min_version, TlsVersion::Tls12);
    assert_eq!(c.tls.policy.max_version, TlsVersion::Tls13);
    assert!(c.tls.policy.cipher_suites.is_empty() && c.tls.policy.curves.is_empty());
    assert!(c.tls.policy.tickets);
}

#[test]
fn listener_versions_suites_curves_and_tickets_are_decoded() {
    let c = load(&format!(
        "tls:\n  min_version: \"1.3\"\n  max_version: \"1.3\"\n  cipher_suites: [TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256]\n  curves: [X25519, prime256v1]\n  tickets: false\n{SITE}"
    ));
    assert_eq!((c.tls.policy.min_version, c.tls.policy.max_version), (TlsVersion::Tls13, TlsVersion::Tls13));
    assert_eq!(c.tls.policy.cipher_suites, ["TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"]);
    assert_eq!(c.tls.policy.curves, ["X25519", "prime256v1"]);
    assert!(!c.tls.policy.tickets);
}

#[test]
fn the_order_of_suites_is_the_clients_unless_it_is_said() {
    let order = |keys: &str| load(&format!("tls: {{tickets: true{keys}}}\n{SITE}")).tls.policy.cipher_order;
    assert_eq!(order(""), CipherOrder::Client);
    assert_eq!(order(", cipher_order: server"), CipherOrder::Server);
    assert_eq!(order(", cipher_order: client"), CipherOrder::Client);
    assert_error(&format!("tls: {{cipher_order: mine}}\n{SITE}"), "недопустимое значение \"mine\"");
}

#[test]
fn openssl_and_iana_spellings_of_suites_are_accepted() {
    let c = load(&format!(
        "tls:\n  cipher_suites: [ECDHE-RSA-AES128-GCM-SHA256, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_AES_256_GCM_SHA384]\n{SITE}"
    ));
    assert_eq!(c.tls.policy.cipher_suites.len(), 3);
}

#[test]
fn client_auth_crl_is_kept_per_site() {
    let c = load("sites:\n  a.com:\n    to: a:1\n    client_auth: { ca: /etc/ca.pem, crl: /etc/crl.pem }\n  b.com:\n    to: b:1\n    client_auth: { ca: /etc/ca.pem }\n");
    let of = |i: usize| c.sites[i].client_auth.clone().expect("client_auth");
    let auth = |crl| ClientAuth { ca: PathBuf::from("/etc/ca.pem"), required: true, crl, ca_names: true, ca_verify: None, ignored: Default::default() };
    assert_eq!((of(0), of(1)), (auth(Some(PathBuf::from("/etc/crl.pem"))), auth(None)));
}

#[test]
fn a_site_that_asks_for_certificates_has_tls() {
    let of = |more: &str| format!("sites:\n  a.com:\n    to: a:1\n    client_auth: {{ ca: /etc/ca.pem }}\n    {more}\n");
    assert_error(&of("tls: off"), "tls: off");
    load(&of("http: serve")); // over plain HTTP nobody gets in
    assert_error(
        "listen:\n  https: off\nsites:\n  a.com:\n    to: a:1\n    client_auth: { ca: /etc/ca.pem }\n",
        "listen.https",
    );
}

#[test]
fn client_auth_ca_names_is_on_by_default_and_can_be_off() {
    let c = load("sites:\n  a.com:\n    to: a:1\n    client_auth: { ca: /etc/ca.pem, ca_names: false }\n  b.com:\n    to: b:1\n    client_auth: { ca: /etc/ca.pem }\n");
    assert_eq!((c.sites[0].client_auth.as_ref().unwrap().ca_names, c.sites[1].client_auth.as_ref().unwrap().ca_names), (false, true));
    assert_error("sites:\n  a.com:\n    to: a:1\n    client_auth: { ca: /etc/ca.pem, ca_names: 0 }\n", "true");
}

#[test]
fn errors_of_client_certificates_are_ignored_only_when_they_are_named() {
    let of = |keys: &str| format!("sites:\n  a.com:\n    to: a:1\n    client_auth: {{ ca: /etc/ca.pem{keys} }}\n");
    let ignored = |keys: &str| load(&of(keys)).sites[0].client_auth.clone().unwrap().ignored;
    assert!(ignored("").is_none());
    let some = ignored(", ignore_errors: [CERT_HAS_EXPIRED, X509_V_ERR_CERT_REVOKED], ignore_ca_errors: [10]");
    assert_eq!((some.leaf.names(), some.ca.names()), (vec!["CERT_HAS_EXPIRED", "CERT_REVOKED"], vec!["CERT_HAS_EXPIRED"]));
    let all = ignored(", ignore_errors: all");
    assert_eq!((all.leaf.names(), all.ca.names()), (vec!["all"], vec![]));
    assert_error(&of(", ignore_errors: [CERT_IS_OLD]"), "неизвестная ошибка сертификата \"CERT_IS_OLD\"");
    assert_error(&of(", ignore_ca_errors: some"), "ignore_ca_errors: ожидался список");
    // Whoever gets to the admin endpoint may do everything there.
    assert_error(
        "listen: { admin: { address: \"127.0.0.1:9000\", tls: { cert: /a.pem, key: /a.key }, client_auth: { ca: /ca.pem, ignore_errors: all } } }\nsites: { a.com: { to: a:1 } }\n",
        "listen.admin: ignore_errors",
    );
}

#[test]
fn alpn_of_a_listener_for_sites_is_a_list_or_off() {
    let of = |listen: &str| format!("listen: {{ {listen} }}\nsites: {{ a.com: {{ to: a:1 }} }}\n");
    let https = |keys: &str| of(&format!("https: {{ address: \":443\"{keys} }}"));
    let alpn = |keys: &str| load(&https(keys)).listen.https_opts.alpn;
    assert_eq!(alpn(""), None);
    assert_eq!(alpn(", alpn: off"), Some(vec![]));
    assert_eq!(alpn(", alpn: [http/1.1, h2]"), Some(vec!["http/1.1".to_owned(), "h2".to_owned()]));
    assert_error(&https(", alpn: [h2, imap]"), "сайты не говорят на \"imap\"");
    assert_error(&https(", alpn: []"), "список alpn пуст");
    assert_error(&https(", alpn: [h2], proto: h1"), "alpn вместе с proto");
    assert_error(&of("http: { address: \":80\", alpn: [http/1.1] }"), "alpn есть только у TLS");
    let more = |tls: &str| format!("listen: {{ more: {{ in: {{ address: \":8443\", alpn: [http/1.1]{tls} }} }} }}\nsites: {{ \"a.com@in\": {{ to: a:1{site} }} }}\n", site = if tls.is_empty() { "" } else { ", tls: { cert: /a.pem, key: /a.key }" });
    assert_error(&more(""), "alpn есть только у TLS");
    assert_eq!(load(&more(", tls: true")).listen.more[0].opts.alpn, Some(vec!["http/1.1".to_owned()]));
    assert_error("sites: { a.com: { to: a:1 } }\ntcp: [{ listen: { address: \":25\", alpn: [imap] }, to: a:25 }]\n", "tls: {alpn: [imap]}");
}

#[test]
fn the_keys_of_sessions_are_kept_only_when_that_is_said() {
    assert!(!load(SITE).tls.keylog);
    assert!(load(&format!("tls: {{ keylog: true }}\n{SITE}")).tls.keylog);
    assert_error(&format!("tls: {{ keylog: /tmp/keys }}\n{SITE}"), "true");
}

/// Early data comes with a session that this process keeps and that is used once.
#[test]
fn early_data_is_off_by_default_and_needs_a_session_that_is_kept_here() {
    let of = |tls: &str, listen: &str| format!("tls: {{ {tls} }}\nlisten: {{ {listen} }}\nsites: {{ a.com: {{ to: a:1 }} }}\n");
    let (https, http3) = ("https: { address: \":443\", early_data: true }", "http3: { early_data: true }");
    let c = load(&of("", ""));
    assert!(!c.listen.https_opts.early_data && !BackendTls::default().early_data);
    let c = load(&of("", &format!("{https}, {http3}")));
    assert!(c.listen.https_opts.early_data && c.listen.http3.unwrap().early_data);
    assert!(!load(&of("", &format!("{https}, http3: on"))).listen.http3.unwrap().early_data, "HTTP/3 says it for itself");
    for listen in [https, http3] {
        assert_error(&of("ticket_keys: /etc/keys", listen), "early_data не работает вместе с tls.ticket_keys");
        assert_error(&of("session_cache: 0", listen), "early_data не работает вместе с tls.session_cache");
        assert_error(&of("max_version: \"1.2\"", listen), "early_data не работает вместе с tls.max_version");
    }
    assert_error(&of("", "http: { address: \":80\", early_data: true }"), "early_data есть только у TLS");
    assert_error("sites: { a.com: { to: a:1 } }\ntcp: [{ listen: { address: \":25\", early_data: true }, to: a:25 }]\n", "early_data есть только у HTTPS");
    let server = |keys: &str| format!("sites: {{ a.com: {{ to: \"https://a:1\", backend_tls: {{ early_data: true{keys} }} }} }}\n");
    load(&server(""));
    assert_error(&server(", session_reuse: false"), "только в возобновлённой сессии");
    assert_error(&server(", max_version: \"1.2\""), "только в возобновлённой сессии");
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

#[test]
fn a_default_certificate_is_a_path() {
    let c = load(&format!("tls:\n  default_cert: /etc/ssl/default.pem\n{SITE}"));
    assert_eq!(c.tls.default_cert, Some(CertRef::Path(PathBuf::from("/etc/ssl/default.pem"))));
    assert_eq!(load(SITE).tls.default_cert, None);
}

/// A TCP listener with the block `tls`, after the lines `top`.
fn tcp(top: &str, tls: &str) -> String {
    format!("{top}tcp:\n  - listen: \":993\"\n    to: 10.0.0.1:143\n    tls: {tls}\n")
}

#[test]
fn a_tcp_listener_has_its_own_certificates() {
    let c = load(&tcp("", "{ cert: /etc/mail.pem, certs: [/etc/more/], alpn: [imap], client_auth: { ca: /etc/ca.pem, verify: optional } }"));
    let tls = c.tcp[0].tls.clone().unwrap();
    assert_eq!((tls.cert, tls.key), (Some(PathBuf::from("/etc/mail.pem")), None));
    assert_eq!(tls.certs, [CertRef::Path(PathBuf::from("/etc/more/"))]);
    assert_eq!(tls.alpn, ["imap"]);
    assert!(tls.client_auth.is_some_and(|c| !c.required));
    let without = load("tcp:\n  - listen: \":993\"\n    to: 10.0.0.1:143\n");
    assert_eq!(without.tcp[0].tls, None);
}

/// Said once for all listeners, and otherwise only where it differs.
#[test]
fn the_versions_and_suites_of_a_tcp_listener_are_those_of_the_top_level() {
    let top = "tls: { min_version: \"1.3\", curves: [X25519], tickets: false }\n";
    let same = load(&tcp(top, "{ cert: /a.pem }"));
    assert_eq!(same.tcp[0].tls.as_ref().unwrap().policy, same.tls.policy);
    let other = load(&tcp(top, "{ cert: /a.pem, min_version: \"1.2\", tickets: true }"));
    let policy = &other.tcp[0].tls.as_ref().unwrap().policy;
    assert_eq!((policy.min_version, policy.tickets), (TlsVersion::Tls12, true));
    assert_eq!(policy.curves, ["X25519"]);
}

#[test]
fn a_tcp_tls_that_cannot_work_is_an_error() {
    for (tls, needle) in [
        ("{}", "tls без сертификата"),
        ("{ certs: [] }", "tls без сертификата"),
        ("{ key: /a.key }", "tls без сертификата"),
        ("{ key: /a.key, certs: [/a.pem] }", "tls без сертификата"),
        ("{ cert: /a.pem, alpn: [\"\"] }", "ALPN"),
        ("{ cert: /a.pem, min_version: \"1.3\", max_version: \"1.2\" }", "min_version выше max_version"),
        ("{ cert: /a.pem, client_auth: { verify: optional } }", "ca"),
        ("{ cert: /a.pem, acme_email: a@b.test }", "acme_email"),
    ] {
        assert_error(&tcp("", tls), needle);
    }
    // What the top level allows and what the listener allows make no sense together.
    assert_error(&tcp("tls: { min_version: \"1.3\" }\n", "{ cert: /a.pem, max_version: \"1.2\" }"), "min_version выше max_version");
}

/// `tls: { … }` of one server: what it does not say is as the route has it.
#[test]
fn a_server_can_have_tls_settings_of_its_own() {
    let servers = |listed: &str| {
        let yaml = format!(
            "sites:\n  a.com:\n    to:\n      - {{ addr: \"b.internal:443\", tls: {listed} }}\n      - https://c.internal\n    \
             backend_tls: {{ ca: /etc/ca.pem, sni: route.test, cert: /etc/c.pem, key: /etc/c.key, min_version: \"1.3\" }}\n"
        );
        let mut config = from_yaml(&yaml, "t.yaml").map_err(|e| e[0].message.clone())?;
        match config.sites.remove(0).routes.remove(0).action {
            Action::Proxy(p) => Ok::<_, String>((p.backends[0].tls_as(&p.backend_tls).clone(), p)),
            other => panic!("{other:?}"),
        }
    };
    let (own, p) = servers("{ sni: own.test }").unwrap();
    assert!(p.backends[0].tls && p.backends[1].tls && p.backends[1].own_tls.is_none());
    assert_eq!(own, BackendTls { sni: Some(Sni::Name("own.test".into())), ..p.backend_tls.clone() });
    assert_eq!(p.backends[1].tls_as(&p.backend_tls), &p.backend_tls);

    // Without verification the CA of the route has nothing to say, and a certificate goes with its key.
    let (own, _) = servers("{ verify: false, cert: /etc/d.pem, key: /etc/d.key }").unwrap();
    assert_eq!((own.verify, own.ca, own.cert, own.key), (false, None, Some("/etc/d.pem".into()), Some("/etc/d.key".into())));
    assert!(servers("{ cert: /etc/d.pem }").unwrap_err().contains("cert и key"));
    assert!(servers("{ sny: own.test }").unwrap_err().contains("sny"));
    assert_eq!(servers("true").unwrap().0, p.backend_tls);
}
