//! The most common haproxy.cfg: a frontend on port 80 that sends everybody to HTTPS, and one with TLS.
//! Its sites say so themselves, because UniProxy has one set of sites for both listeners.

use crate::common::*;

const HTTPS: &str = "frontend https\n    bind :443 ssl crt /etc/ssl/a.pem\n    mode http\n    acl h hdr(host) -i a.example.com\n    use_backend app if h\n    default_backend app\n\
                     backend app\n    mode http\n    server s1 10.0.0.1:8080\n";

fn rules(cfg: &uniproxy_config::Config, host: &str) -> Vec<String> {
    site(cfg, host).http_request.iter().map(|r| r.text.clone()).collect()
}

#[test]
fn sites_send_plain_requests_to_https_as_the_other_frontend_did() {
    for (line, rule) in [
        ("http-request redirect scheme https code 301", "redirect scheme https code 301 unless { ssl_fc }"),
        ("http-request redirect scheme https unless { ssl_fc }", "redirect scheme https unless { ssl_fc }"),
        ("redirect scheme https code 301 if !{ ssl_fc }", "redirect scheme https code 301 unless { ssl_fc }"),
    ] {
        let (cfg, d) = ok(&format!("frontend http\n    bind :80\n    mode http\n    {line}\n{HTTPS}"));
        for host in ["a.example.com", "*"] {
            assert_eq!(rules(&cfg, host), [rule], "{host}: {line}");
        }
        assert!(!d.iter().any(|x| x.message.contains("HTTP")), "nothing is lost, so nothing is said: {d:#?}");
    }
}

#[test]
fn a_frontend_that_does_more_than_that_is_named() {
    let http = "frontend http\n    bind :80\n    mode http\n    acl le path_beg /.well-known/acme-challenge/\n    http-request redirect scheme https unless le\n    use_backend app if le\n";
    let (cfg, d) = ok(&format!("{http}{}", HTTPS.replace("    default_backend app\n", "")));
    assert_eq!(rules(&cfg, "a.example.com"), ["redirect scheme https unless { ssl_fc }"]);
    assert!(d.iter().any(|x| x.message.contains("a.example.com") && x.message.contains("перенаправляются на HTTPS")), "{d:#?}");
}

#[test]
fn without_a_redirect_a_site_of_https_does_not_answer_in_the_clear() {
    let http = "frontend http\n    bind :80\n    mode http\n    acl o hdr(host) -i old.example.com\n    use_backend app if o\n";
    let (cfg, _) = ok(&format!("{http}{}", HTTPS.replace("    default_backend app\n", "")));
    assert_eq!(rules(&cfg, "a.example.com"), ["deny unless { ssl_fc }"]);
    assert_eq!(rules(&cfg, "old.example.com"), ["deny if { ssl_fc }"]);
}

#[test]
fn a_frontend_and_its_backend_may_have_the_same_name() {
    let (cfg, _) = ok("frontend web\n    bind :80\n    mode http\n    default_backend web\nbackend web\n    mode http\n    server s1 10.0.0.1:8080\n");
    assert_eq!(cfg.sites.len(), 1);
    for twice in ["frontend web\n    bind :80\n    mode http\n    default_backend web\nfrontend web\n    bind :81\n", "listen web\n    bind :80\n    mode http\n    server s1 10.0.0.1:80\nbackend web\n    mode http\n    server s1 10.0.0.1:80\n"] {
        assert!(fail(twice).iter().any(|x| x.message.contains("уже используется")), "{twice}");
    }
}
