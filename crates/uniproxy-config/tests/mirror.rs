//! `mirror` of routes, and of sites in the short form.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{ByName, ByteSize, Config, Mirror};

fn read(yaml: &str) -> Config {
    from_yaml(yaml, "t.yaml").unwrap_or_else(|e| panic!("{e:?}"))
}

fn route(mirror: &str) -> String {
    format!("sites:\n  a.test:\n    routes:\n      - {{ path: /a, to: 1.2.3.4:80 }}\n      - {{ to: 1.2.3.4:80, mirror: {mirror} }}\n      - {{ name: b, path: /b, to: 1.2.3.4:81 }}\n")
}

#[test]
fn servers_of_a_mirror_get_a_route_of_their_own_behind_the_others() {
    let c = read(&route("{ to: [10.0.0.9:80, 10.0.0.8:80] }"));
    let routes = &c.sites[0].routes;
    assert_eq!(routes.len(), 4);
    let Mirror { route, sample, body, max_body, timeout, max_copies } = routes[1].mirror.clone().unwrap();
    assert_eq!((route.text.as_str(), route.line), ("a.test_2.mirror", 5));
    assert_eq!((sample, body, max_body, timeout, max_copies), (1_000_000, true, ByteSize(65536), Duration::from_secs(5), 1000));
    let own = &routes[3];
    assert_eq!((own.name.as_ref().unwrap().name.as_str(), own.by_name, own.for_copies), ("a.test_2.mirror", ByName::Only, true));
    assert_eq!(own.action.proxy().unwrap().backends.len(), 2);
    assert!(routes[..3].iter().all(|r| !r.for_copies) && routes[0].mirror.is_none());

    // The short form, and a route with a name.
    let c = read("sites:\n  a.test: { to: 1.2.3.4:80, mirror: { to: 10.0.0.9:80, sample: 0.5%, body: false, max_body: 1m, timeout: 300ms, max_copies: 7 } }\n  b.test: { routes: [{ name: api, to: 1.2.3.4:80, mirror: { to: 10.0.0.9:80 } }] }\n");
    let m = c.sites[0].routes[0].mirror.clone().unwrap();
    assert_eq!((m.route.text.as_str(), m.sample, m.body, m.max_body, m.timeout, m.max_copies), ("a.test.mirror", 5000, false, ByteSize(1 << 20), Duration::from_millis(300), 7));
    assert_eq!(c.sites[1].routes[1].name.as_ref().unwrap().name, "api.mirror");
}

#[test]
fn a_route_that_is_named_stays_as_it_is() {
    let c = read(&route("{ route: b, sample: 10% }"));
    let routes = &c.sites[0].routes;
    assert_eq!((routes.len(), routes[1].mirror.as_ref().unwrap().route.text.as_str(), routes[1].mirror.as_ref().unwrap().sample), (3, "b", 100_000));
}

#[test]
fn what_it_cannot_be_is_an_error_at_its_place() {
    for (value, message) in [
        ("{ sample: 10% }", "нужен to или route"),
        ("{ to: 10.0.0.9:80, route: b }", "to и route"),
        ("{ to: [] }", "to"),
        ("{ route: \"a b\" }", "неверное имя маршрута"),
        ("{ route: b, sample: 0% }", "sample"),
        ("{ route: b, sample: 101% }", "sample"),
        ("{ route: b, sample: 10 }", "sample"),
        ("{ route: b, sample: \"-1%\" }", "sample"),
        ("{ route: b, sample: \"nan%\" }", "sample"),
        ("{ route: b, max_body: 65m }", "не больше 64m"),
        ("{ route: b, max_copies: 0 }", "max_copies"),
        ("{ route: b, timeout: 5 }", "5"),
        ("{ route: b, too: b }", "неизвестный ключ"),
        ("staging", "ключ: значение"),
    ] {
        let errors = from_yaml(&route(value), "t.yaml").unwrap_err();
        assert!(errors.iter().any(|e| e.to_string().contains(message) && e.to_string().contains("t.yaml:5:")), "{value}: {errors:?}");
    }
    for yaml in [
        // Without servers there is nothing to copy.
        "sites: { a.test: { files: /srv, mirror: { to: 10.0.0.9:80 } } }",
        "sites: { a.test: { routes: [{ redirect: { to: \"https://b.test/\" }, mirror: { to: 10.0.0.9:80 } }] } }",
        "sites: { a.test: { mirror: { to: 10.0.0.9:80 }, routes: [{ to: 1.2.3.4:80 }] } }",
        // The name that its servers would get is taken.
        "sites: { a.test: { routes: [{ name: api, to: 1.2.3.4:80, mirror: { to: 10.0.0.9:80 } }, { name: api.mirror, path: /x, to: 1.2.3.4:80 }] } }",
    ] {
        assert!(from_yaml(yaml, "t.yaml").is_err(), "{yaml}");
    }
}
