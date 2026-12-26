//! Addresses of sites, ports, certificates, the redirect to HTTPS, and one host on both ports.

use uniproxy_config::model::{HttpMode, TlsMode};

use crate::support::*;

fn hosts(src: &str) -> Vec<String> {
    ok(src).0.sites.iter().map(|s| s.key().into_owned()).collect()
}

#[test]
fn a_name_is_served_over_https_and_http_leads_there() {
    let (cfg, _, text) = ok("example.com, www.example.com {\n\trespond a\n}\n");
    assert!(text.contains("  http: \":80\"\n  https: \":443\"\n  http3: on\n"), "{text}");
    for s in &cfg.sites {
        assert_eq!(s.http, HttpMode::Redirect);
        assert!(matches!(s.tls, TlsMode::Auto { .. }));
    }
    assert_eq!(hosts("example.com, www.example.com {\n\trespond a\n}\n"), ["example.com", "www.example.com"]);
}

#[test]
fn a_block_with_several_names_is_written_once() {
    let text = yaml("a.test, b.test,\nc.test {\n\trespond /x hello\n\treverse_proxy app:1\n}\n");
    assert_eq!(text.matches("hello").count(), 1, "{text}");
    assert_eq!(text.matches("import: site_1").count(), 3, "{text}");
}

#[test]
fn names_that_no_authority_knows_have_certificates_of_our_own() {
    for name in ["localhost", "app.internal", "nas.home.arpa", "x.localhost"] {
        assert_eq!(ok(&format!("{name} {{\n\trespond a\n}}\n")).0.sites[0].tls, TlsMode::Internal, "{name}");
    }
    assert_eq!(ok("a.test {\n\ttls internal\n\trespond a\n}\n").0.sites[0].tls, TlsMode::Internal);
    assert_eq!(ok("{\n\tlocal_certs\n}\na.test {\n\trespond a\n}\n").0.sites[0].tls, TlsMode::Internal);
}

#[test]
fn certificates_of_files_and_accounts() {
    let (cfg, _, text) = ok("{\n\temail ops@a.test\n\tacme_ca https://ca.test/dir\n}\na.test {\n\ttls /c.pem /c.key\n\trespond a\n}\nb.test {\n\ttls me@b.test\n\trespond b\n}\nc.test {\n\trespond c\n}\n");
    assert!(matches!(&cfg.sites[0].tls, TlsMode::Manual { cert, .. } if cert.display().to_string() == "/c.pem"));
    assert!(matches!(&cfg.sites[1].tls, TlsMode::Auto { section } if section == "acme_1"));
    assert!(matches!(&cfg.sites[2].tls, TlsMode::Auto { section } if section == "default"));
    assert!(text.contains("acme_email: \"ops@a.test\"") && text.contains("acme_1: {ca: \"https://ca.test/dir\", email: \"me@b.test\"}"), "{text}");
}

#[test]
fn a_site_without_a_certificate_is_an_error_and_not_a_site_without_tls() {
    refused("*.a.test {\n\trespond a\n}\n", 1, "запись в DNS");
    refused("https:// {\n\trespond a\n}\n", 1, "нужен свой сертификат");
    refused("1.2.3.4 {\n\trespond a\n}\n", 1, "только на имена");
    refused("{\n\tauto_https off\n}\na.test {\n\trespond a\n}\n", 4, "auto_https");
    refused("a.test {\n\ttls {\n\t\tdns cloudflare token\n\t}\n\trespond a\n}\n", 3, "провайдеров DNS");
    refused("a.test {\n\ttls {\n\t\ton_demand\n\t}\n\trespond a\n}\n", 3, "рукопожатия");
    ok("*.a.test {\n\ttls /c.pem /c.key\n\trespond a\n}\n");
}

#[test]
fn versions_ciphers_and_clients() {
    let (cfg, _, text) = ok("a.test {\n\ttls {\n\t\tprotocols tls1.3\n\t\tcurves x25519 secp384r1\n\t\tclient_auth {\n\t\t\tmode require_and_verify\n\t\t\ttrust_pool file /ca.pem\n\t\t}\n\t}\n\trespond a\n}\n");
    assert!(cfg.sites[0].client_auth.is_some());
    assert!(text.contains("min_version: \"1.3\"") && text.contains("curves: [X25519, P-384]"), "{text}");
    ok("a.test {\n\ttls {\n\t\tciphers TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n\t}\n\trespond a\n}\n");
    refused("a.test {\n\ttls {\n\t\tprotocols tls1.3\n\t}\n\trespond a\n}\nb.test {\n\ttls {\n\t\tprotocols tls1.2\n\t}\n\trespond a\n}\n", 9, "один на все сайты");
    // What nobody verifies would only look like protection.
    refused("a.test {\n\ttls {\n\t\tclient_auth {\n\t\t\tmode require\n\t\t}\n\t}\n\trespond a\n}\n", 4, "никто не проверяет");
    refused("a.test {\n\ttls {\n\t\tclient_auth {\n\t\t\ttrust_pool inline {\n\t\t\t}\n\t\t}\n\t}\n\trespond a\n}\n", 4, "trust_pool");
}

#[test]
fn other_ports_are_other_addresses() {
    let src = "a.test {\n\trespond a\n}\na.test:8443 {\n\trespond b\n}\n:8080 {\n\trespond c\n}\n";
    assert_eq!(hosts(src), ["a.test", "*@port_8080", "a.test@port_8443"]);
    let text = yaml(src);
    assert!(text.contains("port_8443: {address: \":8443\", tls: true}") && text.contains("port_8080: \":8080\""), "{text}");
    // A site on one other port alone is the main one, and the redirect knows the port.
    assert!(yaml("a.test:8443 {\n\trespond a\n}\n").contains("  http: \":80\"\n  https: \":8443\"\n"));
    assert!(yaml(":8080 {\n\trespond a\n}\n").contains("  http: \":8080\"\n  https: off\n"));
}

#[test]
fn a_site_on_another_port_has_its_redirect_from_port_80() {
    let text = yaml("a.test {\n\trespond a\n}\nb.test:8443 {\n\trespond b\n}\n");
    assert!(text.contains("redirect location https://%[req.hdr(host),host_only]:8443%[pathq] code 308"), "{text}");
    let text = yaml("{\n\tauto_https disable_redirects\n}\na.test {\n\trespond a\n}\nb.test:8443 {\n\trespond b\n}\n");
    assert!(!text.contains("redirect"), "{text}");
}

#[test]
fn without_redirects_http_has_nothing_of_the_site() {
    let (cfg, _, text) = ok("{\n\tauto_https disable_redirects\n}\na.test {\n\ttls /c.pem /c.key\n\trespond a\n}\nhttp://b.test {\n\trespond b\n}\n");
    assert_eq!(cfg.sites[0].http, HttpMode::Serve);
    assert!(text.contains("return status 404 if !{ ssl_fc }"), "{text}");
}

#[test]
fn one_host_that_says_other_things_without_tls() {
    let src = "http://a.test {\n\tredir https://{host}{uri} 301\n}\na.test {\n\treverse_proxy app:1\n}\n";
    let (cfg, _, text) = ok(src);
    assert_eq!((cfg.sites.len(), cfg.sites[0].http), (1, HttpMode::Serve));
    assert!(text.contains("redirect location https://%[req.hdr(host),host_only]%[pathq] code 301 if !{ ssl_fc }"), "{text}");
    // The same block for both is one site without conditions.
    let (cfg, _, text) = ok("http://a.test, https://a.test {\n\treverse_proxy app:1\n}\n");
    assert_eq!((cfg.sites.len(), cfg.sites[0].http, text.contains("ssl_fc")), (1, HttpMode::Serve, false));
    // (The sockets of the tests are without TLS.)
    let a = server("a", "200 OK", "");
    let p = Proxy::of(&format!("http://a.test {{\n\thandle /x/* {{\n\t\treverse_proxy {a}\n\t}}\n}}\na.test {{\n\ttls /c.pem /c.key\n\trespond tls\n}}\n").replace("a.test {\n\ttls /c.pem /c.key\n\trespond tls\n}\n", ""));
    assert_eq!((p.get("/x/1").by(), p.get("/y").body.as_str()), ("a", ""));
}

#[test]
fn addresses_to_listen_on() {
    let text = yaml(":80 {\n\tbind 127.0.0.1 ::1\n\trespond a\n}\n");
    assert!(text.contains("http: [\"127.0.0.1:80\", \"[::1]:80\"]"), "{text}");
    assert!(yaml(":80 {\n\tbind unix//run/caddy.sock\n\trespond a\n}\n").contains("http: \"unix:/run/caddy.sock\""));
    assert!(yaml("{\n\tdefault_bind 10.0.0.1\n}\n:80 {\n\trespond a\n}\n").contains("http: \"10.0.0.1:80\""));
    refused(":80 {\n\tbind eth0\n\trespond a\n}\n", 1, "bind eth0");
}

#[test]
fn addresses_that_are_none() {
    refused("a.test/x {\n\trespond a\n}\n", 1, "пути");
    refused("a.test {\n\trespond a\n}\na.test {\n\trespond b\n}\n", 4, "уже есть");
    refused("a.*.test {\n\trespond a\n}\n", 1, "первой меткой");
    refused("ftp://a.test {\n\trespond a\n}\n", 1, "ftp");
}

#[test]
fn a_file_of_one_site_needs_no_braces() {
    let p = Proxy::of(":80\nrespond /a a\nroute {\n\trespond rest\n}\n");
    assert_eq!((p.get("/a").body.as_str(), p.get("/b").body.as_str()), ("rest", "rest"));
    warned(":80\nrespond /a a\nroute {\n\trespond rest\n}\n", 2, "не доходит");
}
