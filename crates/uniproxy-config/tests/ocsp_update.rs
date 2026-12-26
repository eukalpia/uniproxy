//! `tls.ocsp`: the automatic update of stapled OCSP responses. Off by default; the delays and the
//! timeout are durations; a bad value is an error with its place.

use std::time::Duration;

use uniproxy_config::from_yaml;

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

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
fn ocsp_update_is_off_and_takes_haproxy_defaults() {
    let c = load(SITE);
    let o = &c.tls.ocsp;
    assert!(!o.update, "no request leaves the process unless asked");
    assert_eq!((o.min_delay, o.max_delay, o.timeout), (Duration::from_secs(300), Duration::from_secs(3600), Duration::from_secs(10)));
    assert_eq!(o.proxy, None);
}

#[test]
fn ocsp_keys_are_read() {
    let c = load(&format!("tls:\n  ocsp:\n    update: true\n    min_delay: 2m\n    max_delay: 30m\n    timeout: 3s\n    proxy: http://proxy.local:3128\n{SITE}"));
    let o = &c.tls.ocsp;
    assert!(o.update);
    assert_eq!((o.min_delay, o.max_delay, o.timeout), (Duration::from_secs(120), Duration::from_secs(1800), Duration::from_secs(3)));
    assert_eq!(o.proxy.as_deref(), Some("http://proxy.local:3128"));
}

#[test]
fn a_minimum_above_the_maximum_and_a_bad_proxy_are_errors() {
    let e = errors(&format!("tls:\n  ocsp:\n    min_delay: 2h\n    max_delay: 1h\n{SITE}"));
    assert!(e.contains("min_delay"), "{e}");
    let e = errors(&format!("tls:\n  ocsp:\n    proxy: socks5://x:1\n{SITE}"));
    assert!(e.contains("прокси"), "{e}");
    let e = errors(&format!("tls:\n  ocsp:\n    updat: on\n{SITE}"));
    assert!(e.contains("updat"), "an unknown key is named: {e}");
}

#[test]
fn the_ocsp_of_one_certificate_is_read_and_a_second_entry_of_it_is_an_error() {
    let c = load(&format!("tls:\n  cert_options: [{{cert: a.pem, ocsp: a.der, issuer: ca.pem, ocsp_update: true}}, {{cert: b.pem}}]\n{SITE}"));
    let [a, b] = c.tls.cert_options.as_slice() else { panic!("two entries: {:?}", c.tls.cert_options) };
    assert_eq!((a.cert.to_str(), a.ocsp.as_ref().and_then(|p| p.to_str()), a.issuer.as_ref().and_then(|p| p.to_str()), a.ocsp_update), (Some("a.pem"), Some("a.der"), Some("ca.pem"), true));
    assert!(b.ocsp.is_none() && b.issuer.is_none() && !b.ocsp_update);
    assert!(errors(&format!("tls:\n  cert_options: [{{cert: a.pem}}, {{cert: a.pem}}]\n{SITE}")).contains("дважды"));
    assert!(errors(&format!("tls:\n  cert_options: [{{ocsp: a.der}}]\n{SITE}")).contains("cert"));
    assert!(errors(&format!("tls:\n  cert_options: [{{cert: a.pem, oscp: a.der}}]\n{SITE}")).contains("oscp"));
}

/// `load ... jwt on` of HAProxy: the names that a rule or a variable may say, and their files.
#[test]
fn the_certificates_for_tokens_have_names() {
    let c = load(&format!("tls:\n  jwt_certs: {{\"@web/api\": certs/api.pem, partner: /etc/partner.pem}}\n{SITE}"));
    let said: Vec<(&str, &str)> = c.tls.jwt_certs.iter().map(|(name, file)| (name.as_str(), file.to_str().unwrap())).collect();
    assert_eq!(said, [("@web/api", "certs/api.pem"), ("partner", "/etc/partner.pem")]);
    assert!(load(SITE).tls.jwt_certs.is_empty());
    assert!(errors(&format!("tls:\n  jwt_certs: [a.pem]\n{SITE}")).contains('2'), "with its line");
    assert!(!errors(&format!("tls:\n  jwt_certs: {{a: \"\"}}\n{SITE}")).is_empty());
}
