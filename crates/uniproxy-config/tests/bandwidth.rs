//! `bandwidth`: the limits, and the sites, routes and listeners that name them.

use std::time::Duration;

use uniproxy_config::model::*;
use uniproxy_config::{Config, from_yaml};

fn load(src: &str) -> Config {
    from_yaml(src, "c.yaml").unwrap_or_else(|e| panic!("{e:?}"))
}

fn error(src: &str) -> String {
    let errors: Vec<String> = from_yaml(src, "c.yaml").expect_err(src).iter().map(ToString::to_string).collect();
    errors.join("\n")
}

const SITE: &str = "sites: { a.test: { to: \"127.0.0.1:1\" } }\n";

fn texts(rules: &[RuleText]) -> Vec<&str> {
    rules.iter().map(|r| r.text.as_str()).collect()
}

#[test]
fn a_limit_has_a_way_a_speed_and_perhaps_a_key() {
    let c = load(&format!(
        "bandwidth:\n  slow: {{ download: 1m/s }}\n  up: {{ upload: 64k/100ms, per: \"req.hdr(x-key)\", min_size: 4k }}\n  day: {{ download: 5g/24h }}\n{SITE}"
    ));
    let slow = BandwidthDef {
        name: "slow".into(),
        way: BandwidthWay::Download,
        bytes: 1 << 20,
        period: Duration::from_secs(1),
        per: None,
        min_size: 1460,
        file: "c.yaml".into(),
        line: 2,
    };
    let up = BandwidthDef {
        name: "up".into(),
        way: BandwidthWay::Upload,
        bytes: 64 << 10,
        period: Duration::from_millis(100),
        per: Some("req.hdr(x-key)".into()),
        min_size: 4096,
        line: 3,
        ..slow.clone()
    };
    assert_eq!(c.bandwidth[..2], [slow, up]);
    assert_eq!((c.bandwidth[2].bytes, c.bandwidth[2].period), (5 << 30, Duration::from_secs(86_400)));
}

#[test]
fn what_makes_no_sense_is_refused() {
    let limit = |body: &str| error(&format!("bandwidth: {{ x: {body} }}\n{SITE}"));
    assert!(limit("{ per: src }").contains("download и upload"));
    assert!(limit("{ download: 1m/s, upload: 1m/s }").contains("download и upload"));
    assert!(limit("{ download: 10m }").contains("неверная скорость"));
    assert!(limit("{ download: 0m/s }").contains("больше 0"));
    assert!(limit("{ download: 10/s }").contains("укажите единицу"));
    assert!(limit("{ download: 1m/d }").contains("неверная длительность"));
    assert!(limit("{ download: 1m/s, min_size: 1m }").contains("min_size"));
    assert!(limit("{ download: 1m/s, key: src }").contains("неизвестный ключ"));
    assert!(error(&format!("bandwidth: {{ \"a b\": {{ download: 1m/s }} }}\n{SITE}")).contains("неверное имя лимита"));
}

#[test]
fn a_site_a_route_and_a_listener_name_their_limits_before_other_rules() {
    let c = load(
        "bandwidth: { a: { download: 1m/s }, b: { upload: 1m/s } }\n\
         sites:\n\
         \x20 one.test:\n    to: \"127.0.0.1:1\"\n    bandwidth: a\n    http_request: [\"set-header x y\"]\n\
         \x20 two.test:\n    bandwidth: [a, b]\n    routes:\n      - { path: /x/*, to: \"127.0.0.1:1\", bandwidth: b }\n      - { to: \"127.0.0.1:1\" }\n\
         tcp:\n  - { listen: \":2000\", to: \"127.0.0.1:1\", bandwidth: [b], tcp_request: [\"inspect-delay 1s\"] }\n",
    );
    let [one, two] = &c.sites[..] else { panic!() };
    assert_eq!(texts(&one.http_request), ["set-bandwidth-limit a", "set-header x y"]);
    assert_eq!(one.http_request[0].line, 5);
    assert_eq!(texts(&two.http_request), ["set-bandwidth-limit a", "set-bandwidth-limit b"]);
    assert_eq!(texts(&two.routes[0].http_request), ["set-bandwidth-limit b"]);
    assert!(two.routes[1].http_request.is_empty());
    assert_eq!(texts(&c.tcp[0].tcp_request), ["content set-bandwidth-limit b", "inspect-delay 1s"]);
}

#[test]
fn a_name_is_a_name_and_a_redirect_has_no_body_to_limit() {
    let site = |body: &str| error(&format!("sites: {{ a.test: {{ {body} }} }}\n"));
    assert!(site("to: \"127.0.0.1:1\", bandwidth: \"a if { src 1.1.1.1 }\"").contains("неверное имя лимита"));
    assert!(site("to: \"127.0.0.1:1\", bandwidth: []").contains("пуст"));
    assert!(site("routes: [{ redirect: { to: /x }, bandwidth: a }]").contains("\"bandwidth\" нельзя использовать вместе с redirect"));
}
