//! `tcp-request connection` and `session` of HTTP frontends become `listen.tcp_request`.

use crate::common::*;

use uniproxy_config::model::Config;

const APP: &str = "backend app\n    mode http\n    server s1 10.0.0.1:8080\n";

/// A frontend with this `bind`, these rules and one host.
fn front(name: &str, bind: &str, rules: &str, host: &str) -> String {
    format!("frontend {name}\n    mode http\n    bind {bind}\n{rules}    use_backend app if {{ hdr(host) -i {host} }}\n")
}

fn rules(cfg: &Config) -> Vec<&str> {
    cfg.listen.tcp_request.iter().map(|r| r.text.as_str()).collect()
}

#[test]
fn the_rules_of_a_frontend_are_those_of_the_listeners() {
    let own = "    stick-table type ip size 1k expire 1m store conn_rate(10s)\n\
        \x20   acl office src 10.0.0.0/8\n\
        \x20   tcp-request connection track-sc0 src\n\
        \x20   tcp-request connection reject if !office { src_conn_rate gt 100 }\n\
        \x20   tcp-request session set-var(sess.port) src_port\n";
    let (cfg, _) = ok(&(front("web", ":80", own, "a.test") + APP));
    assert_eq!(
        rules(&cfg),
        ["connection track-sc0 src table web", "connection reject if !office { src_conn_rate(web) gt 100 }", "session set-var(sess.port) src_port"]
    );
    let acls: Vec<_> = cfg.listen.acls.iter().map(|a| (a.name.as_str(), a.body.text.as_str())).collect();
    assert_eq!(acls, [("office", "src 10.0.0.0/8")]);
}

#[test]
fn frontends_that_want_the_same_share_their_rules() {
    let own = "    acl bad src 192.0.2.0/24\n    tcp-request connection reject if bad\n";
    let src = front("plain", ":80", own, "a.test") + &front("secure", ":443 ssl crt a.pem", own, "b.test") + APP;
    let (cfg, _) = ok(&src);
    assert_eq!(rules(&cfg), ["connection reject if bad"]);
}

#[test]
fn a_rule_of_one_frontend_is_for_its_listener_only() {
    let own = "    acl bad src 192.0.2.0/24\n\
        \x20   tcp-request connection silent-drop if bad\n\
        \x20   tcp-request session reject unless { ssl_fc_sni -m found }\n";
    let src = front("plain", ":80", "", "a.test") + &front("secure", ":443 ssl crt a.pem", own, "b.test") + APP;
    let (cfg, _) = ok(&src);
    assert_eq!(
        rules(&cfg),
        ["connection silent-drop if bad { fe_name https }", "session reject unless { ssl_fc_sni -m found } || !{ fe_name https }"]
    );
}

#[test]
fn two_wishes_for_one_listener_are_an_error() {
    let src = front("one", ":80", "    tcp-request connection reject if { src 192.0.2.1 }\n", "a.test") + &front("two", ":80", "", "b.test") + APP;
    let d = fail(&src);
    assert!(has_error(&d, 4, "listen.tcp_request"), "{d:#?}");
}

#[test]
fn content_rules_belong_to_http_request() {
    // HAProxy runs `tcp-request content` for each request of a `mode http` frontend, before its
    // http-request rules: the rule is the site's first http-request rule (see tcp_content_http.rs).
    let src = front("web", ":80", "    tcp-request content reject if { src 192.0.2.1 }\n", "a.test") + APP;
    let (cfg, _) = ok(&src);
    assert_eq!(cfg.sites[0].http_request[0].text, "reject if { src 192.0.2.1 }");
}
