//! `tracing`.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{TraceUse, TrustParent};

const SITES: &str = "sites:\n  a.test:\n    to: 1.2.3.4:80\n";

fn config(block: &str) -> uniproxy_config::Config {
    from_yaml(&format!("tracing:\n{block}{SITES}"), "config.yaml").unwrap_or_else(|e| panic!("{e:?}"))
}

fn wrong(src: &str, at: &str, what: &str) {
    let errors: Vec<String> = from_yaml(src, "config.yaml").expect_err(src).iter().map(ToString::to_string).collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].starts_with(at) && errors[0].contains(what), "{}", errors[0]);
}

#[test]
fn what_is_left_out_has_a_value() {
    let t = config("  endpoint: http://collector.test:4318\n").tracing.unwrap();
    assert_eq!((t.endpoint.https, t.endpoint.host.as_str(), t.endpoint.port, t.endpoint.path.as_str()), (false, "collector.test", 4318, "/v1/traces"));
    assert_eq!((t.service.as_str(), t.sample, t.trust_parent, t.queue), ("uniproxy", 1_000_000, TrustParent::Trusted, 32_768));
    assert!(t.headers.is_empty() && t.attributes.is_empty() && t.ca.is_none());
    assert!(from_yaml(SITES, "config.yaml").unwrap().tracing.is_none());
}

#[test]
fn all_keys() {
    let t = config(
        "  endpoint: https://[::1]/otlp\n  service: edge\n  sample: 0.015\n  headers: { X-Key: env:PATH, b: c }\n  attributes: { deployment.environment: prod }\n  trust_parent: never\n  ca: ca.pem\n  queue: 100\n  timeout: 2s\n",
    )
    .tracing
    .unwrap();
    assert_eq!((t.endpoint.https, t.endpoint.host.as_str(), t.endpoint.port, t.endpoint.path.as_str()), (true, "::1", 443, "/otlp"));
    assert_eq!((t.sample, t.trust_parent, t.queue, t.timeout.as_secs()), (15_000, TrustParent::Never, 100, 2));
    assert_eq!(t.headers[0].0, "x-key");
    assert_eq!(t.headers[0].1.0, std::env::var("PATH").unwrap());
    assert!(!format!("{t:?}").contains(&std::env::var("PATH").unwrap()), "secrets are not shown");
    assert_eq!(t.attributes, [("deployment.environment".to_owned(), "prod".to_owned())]);
    for (text, share) in [("always", 1_000_000), ("off", 0), ("1", 1_000_000), ("0", 0)] {
        assert_eq!(config(&format!("  endpoint: http://a\n  sample: {text}\n")).tracing.unwrap().sample, share);
    }
}

#[test]
fn a_site_and_a_route() {
    let c = from_yaml(
        "tracing: { endpoint: \"http://a\" }\nsites:\n  a.test:\n    tracing: off\n    routes:\n      - { path: /x, to: 1.2.3.4:80, tracing: { sample: 0.5 } }\n      - { to: 1.2.3.4:80 }\n",
        "config.yaml",
    )
    .unwrap();
    assert_eq!(c.sites[0].tracing, Some(TraceUse::Off));
    assert_eq!((c.sites[0].routes[0].tracing, c.sites[0].routes[1].tracing), (Some(TraceUse::Sample(500_000)), None));
}

#[test]
fn what_is_wrong_is_told_with_its_place() {
    let block = |more: &str| format!("tracing:\n  endpoint: http://a\n{more}{SITES}");
    for endpoint in ["a:4318", "ftp://a", "http://", "http://u:p@a/", "http://a:0/", "http://a:99999", "http://a/x#y", "\"http://a b\""] {
        wrong(&format!("tracing:\n  endpoint: {endpoint}\n{SITES}"), "config.yaml:2:13", "неверный адрес");
    }
    wrong(&format!("tracing: {{ service: x }}\n{SITES}"), "config.yaml:1", "endpoint");
    wrong(&block("  sample: 1.5\n"), "config.yaml:3:11", "sample");
    wrong(&block("  sample: nan\n"), "config.yaml:3:11", "sample");
    wrong(&block("  trust_parent: maybe\n"), "config.yaml:3:17", "trust_parent");
    wrong(&block("  headers: { content-length: x }\n"), "config.yaml:3", "пишет сам прокси");
    wrong(&block("  headers: { a: env:NO_SUCH_VARIABLE_HERE }\n"), "config.yaml:3", "не задана");
    wrong(&block("  headers: { a: \"x\\ny\" }\n"), "config.yaml:3", "управляющих");
    wrong(&block("  attributes: { service.name: x }\n"), "config.yaml:3", "service");
    wrong(&block("  queue: 1\n"), "config.yaml:3:10", "queue");
    wrong(&block("  ca: ca.pem\n"), "config.yaml:3:3", "https");
    wrong(&block("  sampel: 1\n"), "config.yaml:3:3", "sample");
    wrong(&format!("{SITES}    tracing: off\n"), "config.yaml:4:5", "нет блока tracing");
    wrong("sites:\n  a.test:\n    routes:\n      - { to: 1.2.3.4:80, tracing: off }\n", "config.yaml:4", "нет блока tracing");
}
