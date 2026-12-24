//! `max_keep_alive_queue` of a route: -1 is no limit, 0 and more is how many may wait.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Action, Proxy};

fn proxy_of(c: &uniproxy_config::model::Config) -> &Proxy {
    match &c.sites[0].routes[0].action {
        Action::Proxy(p) => p,
        other => panic!("not a proxy: {other:?}"),
    }
}

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

#[test]
fn the_limit_is_decoded() {
    let c = from_yaml("sites:\n  a.com:\n    to: a:1\n    max_keep_alive_queue: 0\n", "t.yaml").unwrap();
    assert_eq!(proxy_of(&c).max_keep_alive_queue, Some(0));
    let c = from_yaml("sites:\n  a.com:\n    to: a:1\n    max_keep_alive_queue: -1\n", "t.yaml").unwrap();
    assert_eq!(proxy_of(&c).max_keep_alive_queue, None);
    let c = from_yaml(SITE, "t.yaml").unwrap();
    assert_eq!(proxy_of(&c).max_keep_alive_queue, None);
}

#[test]
fn anything_else_is_an_error_at_its_place() {
    let errs = from_yaml("sites:\n  a.com:\n    to: a:1\n    max_keep_alive_queue: -2\n", "t.yaml").unwrap_err();
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].line, 4);
}
