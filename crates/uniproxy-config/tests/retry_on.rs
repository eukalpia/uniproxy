//! `retry_on` (HAProxy `retry-on`) and `redispatch` (HAProxy `option redispatch`) on HTTP routes.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(src: &str) -> Config {
    match from_yaml(src, "config.yaml") {
        Ok(c) => c,
        Err(list) => {
            let lines: Vec<String> = list.iter().map(|e| e.to_string()).collect();
            panic!("expected Ok, got errors:\n{}", lines.join("\n"));
        }
    }
}

fn errors(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => panic!("expected errors for:\n{src}"),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

fn proxy(c: &Config) -> &Proxy {
    match &c.sites[0].routes[0].action {
        Action::Proxy(p) => p,
        other => panic!("expected proxy, got {other:?}"),
    }
}

const BASE: &str = "sites:\n  a.test:\n    to: [10.0.0.1:8080]\n";

#[test]
fn by_default_only_what_can_do_no_harm_is_sent_again() {
    let p = proxy(&load(BASE)).clone();
    assert!(p.retry_on.conn_failure);
    assert!(p.retry_on.safe_empty_response && !p.retry_on.empty_response && p.retry_on.statuses.is_empty());
    assert_eq!(p.redispatch, None, "option redispatch is off by default, as in HAProxy");
    assert!(!p.persist, "option persist is off by default");
}

#[test]
fn retry_on_reads_keywords_and_status_codes_as_a_list_or_a_string() {
    let a = load(&format!("{BASE}    retry_on: [empty-response, 503, 504]\n"));
    let r = &proxy(&a).retry_on;
    assert!(r.empty_response && !r.conn_failure && !r.safe_empty_response);
    assert_eq!(r.statuses, vec![503, 504]);

    let b = load(&format!("{BASE}    retry_on: \"conn-failure response-timeout 502\"\n"));
    let r = &proxy(&b).retry_on;
    assert!(r.conn_failure && r.response_timeout);
    assert_eq!(r.statuses, vec![502]);
}

#[test]
fn retry_on_none_disables_everything() {
    let c = load(&format!("{BASE}    retry_on: none\n"));
    let r = &proxy(&c).retry_on;
    assert!(!r.conn_failure && !r.empty_response && !r.safe_empty_response && r.statuses.is_empty());
}

#[test]
fn retry_on_all_retryable_errors_turns_on_the_error_keywords() {
    let c = load(&format!("{BASE}    retry_on: all-retryable-errors\n"));
    let r = &proxy(&c).retry_on;
    assert!(r.conn_failure && r.empty_response && r.junk_response && r.response_timeout && r.zero_rtt_rejected);
    assert!(r.statuses.is_empty(), "status codes are not part of all-retryable-errors");
}

#[test]
fn retry_on_rejects_unknown_keywords_and_odd_status_codes() {
    for yaml in [
        format!("{BASE}    retry_on: [nope]\n"),
        format!("{BASE}    retry_on: [200]\n"),
        format!("{BASE}    retry_on: [1000]\n"),
        format!("{BASE}    retry_on: [none, 503]\n"),
    ] {
        assert!(!errors(&yaml).is_empty(), "accepted: {yaml}");
    }
}

#[test]
fn redispatch_true_uses_the_last_retry_interval_and_integer_sets_it() {
    let a = load(&format!("{BASE}    redispatch: true\n"));
    assert_eq!(proxy(&a).redispatch, Some(-1), "true is the last-retry interval");
    let b = load(&format!("{BASE}    redispatch: 3\n"));
    assert_eq!(proxy(&b).redispatch, Some(3));
    let c = load(&format!("{BASE}    redispatch: false\n"));
    assert_eq!(proxy(&c).redispatch, None);
    let d = load(&format!("{BASE}    redispatch: 0\n"));
    assert_eq!(proxy(&d).redispatch, None, "0 disables redispatches");
}

#[test]
fn persist_is_a_boolean_on_the_route() {
    assert!(proxy(&load(&format!("{BASE}    persist: true\n"))).persist);
    assert!(!proxy(&load(&format!("{BASE}    persist: false\n"))).persist);
}
