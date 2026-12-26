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

/// `frontend http` with these lines, and one with TLS whose site is `a.example.com` alone.
fn beside(http: &str, https: &str) -> String {
    let https = HTTPS.replace("    default_backend app\n", "").replace("    acl h hdr(host)", &format!("{https}    acl h hdr(host)"));
    format!("frontend http\n    bind :80\n    mode http\n{http}{https}")
}

#[test]
fn who_is_turned_away_without_tls_is_turned_away_and_not_redirected() {
    let http = "    acl bad src 192.0.2.0/24\n    acl slow src_conn_rate(app) gt 9\n    http-request track-sc0 src table app\n    http-request deny if bad or slow\n    http-request silent-drop unless { hdr(user-agent) -m found }\n    http-request redirect scheme https code 301\n    http-request deny\n";
    let src = beside(http, "").replace("backend app\n", "backend app\n    stick-table type ip size 1k expire 1m store conn_rate(10s)\n");
    let (cfg, d) = ok(&src);
    assert_eq!(
        rules(&cfg, "a.example.com"),
        [
            "track-sc0 src table app if !{ ssl_fc }",
            "deny if bad !{ ssl_fc } or slow !{ ssl_fc }",
            "silent-drop unless { hdr(user-agent) -m found } || { ssl_fc }",
            "redirect scheme https code 301 unless { ssl_fc }",
        ]
    );
    let acls: Vec<&str> = site(&cfg, "a.example.com").acls.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(acls, ["h", "bad", "slow"].into_iter().filter(|a| acls.contains(a)).collect::<Vec<_>>());
    assert!(acls.contains(&"bad") && acls.contains(&"slow"), "{acls:?}");
    assert!(d.iter().any(|x| x.message.contains("его правила перенесены")), "{d:#?}");
}

#[test]
fn a_redirect_with_a_condition_keeps_the_refusals_behind_it() {
    let http = "    http-request redirect scheme https if { path / }\n    http-request allow if { path /open }\n    http-request auth unless { src 10.0.0.0/8 }\n";
    let (cfg, d) = ok(&beside(http, ""));
    assert_eq!(
        rules(&cfg, "a.example.com"),
        [
            "redirect scheme https if { path / } !{ ssl_fc }",
            // An `allow` ends the rules of that frontend, and not those of the site.
            "set-var(txn.uniproxy.allowed) bool(true) if { path /open } !{ ssl_fc }",
            "auth unless { src 10.0.0.0/8 } || { var(txn.uniproxy.allowed) -m bool } || { ssl_fc }",
            "redirect scheme https unless { ssl_fc }",
        ]
    );
    assert!(d.iter().any(|x| x.message.contains("вне условия этого redirect")), "{d:#?}");
}

#[test]
fn what_the_refusals_look_at_has_to_come_with_them() {
    let deny = "    acl bad src 192.0.2.0/24\n    http-request deny if bad\n    http-request redirect scheme https\n";
    // One set of ACLs for a site, so a name means one thing.
    let d = fail(&beside(deny, "    acl bad path_beg /bad\n    http-request deny if bad\n"));
    assert!(has_error(&d, 4, "acl bad"), "{d:#?}");
    let (cfg, _) = ok(&beside(deny, "    acl bad src 192.0.2.0/24\n    http-request deny if bad\n"));
    assert_eq!(site(&cfg, "a.example.com").acls.iter().filter(|a| a.name == "bad").count(), 1);
    // A rule that cannot be read is told of at its line.
    let d = fail(&beside(&deny.replace("if bad", "if nobody"), ""));
    assert!(has_error(&d, 5, "nobody"), "{d:#?}");
    let d = fail(&beside("    capture request header x-a len 9\n    http-request deny if { capture.req.hdr(0) x }\n    http-request redirect scheme https\n", ""));
    assert!(has_error(&d, 5, "capture.req"), "{d:#?}");
}

#[test]
fn rules_of_the_answer_that_only_redirects_are_told_of() {
    let (_, d) = ok(&beside("    http-request redirect scheme https\n    http-after-response set-header X-A 1\n", ""));
    assert!(has_warning(&d, 5, "http-after-response"), "{d:#?}");
}
