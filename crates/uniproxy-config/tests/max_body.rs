//! `max_body` of sites and routes.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ByteSize, MaxBody};

fn config(site: &str, route: &str) -> String {
    format!("sites:\n  a.test:\n    max_body: {site}\n    routes:\n      - {{ path: /up, to: 1.2.3.4:80, max_body: {route} }}\n      - {{ to: 1.2.3.4:80 }}\n")
}

#[test]
fn it_is_a_size_or_off() {
    let c = from_yaml(&config("1m", "off"), "t.yaml").unwrap();
    let site = &c.sites[0];
    assert_eq!((site.max_body, site.routes[0].max_body, site.routes[1].max_body), (Some(MaxBody::Of(ByteSize(1 << 20))), Some(MaxBody::Off), None));
    let short = from_yaml("sites: { a.test: { to: 1.2.3.4:80, max_body: 5k } }", "t.yaml").unwrap();
    assert_eq!((short.sites[0].max_body, short.sites[0].routes[0].max_body), (Some(MaxBody::Of(ByteSize(5 << 10))), None));
}

#[test]
fn what_it_cannot_be_is_an_error_at_its_place() {
    for (value, message) in [("10", "укажите единицу"), ("0b", "больше 0"), ("none", "off"), ("-1k", "неверный размер"), ("99999999999g", "слишком большой")] {
        let errors = from_yaml(&config("1m", value), "t.yaml").unwrap_err();
        assert!(errors.iter().any(|e| e.to_string().contains(message) && e.to_string().contains("t.yaml:5:")), "{value}: {errors:?}");
    }
    // The route that is named has its own.
    let used = "sites:\n  a.test:\n    routes:\n      - { path: /a, use_route: b, max_body: 1m }\n      - { name: b, to: 1.2.3.4:80 }\n";
    assert!(from_yaml(used, "t.yaml").is_err());
}
