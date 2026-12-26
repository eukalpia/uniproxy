//! `forward_auth` of sites and routes.

use uniproxy_config::from_yaml;
use uniproxy_config::model::AuthUse;

fn config(forward_auth: &str) -> String {
    format!("sites:\n  a.test:\n    forward_auth: {forward_auth}\n    routes:\n      - {{ name: sso, path: /sso, to: 1.2.3.4:80, forward_auth: off }}\n      - {{ to: 1.2.3.4:80 }}\n")
}

#[test]
fn it_is_read_with_its_defaults() {
    let c = from_yaml(&config("{ route: sso, copy_headers: [Remote-User, X-Email] }"), "t.yaml").unwrap();
    let AuthUse::On(auth) = &c.sites[0].forward_auth else { panic!("{:?}", c.sites[0].forward_auth) };
    assert_eq!((auth.route.text.as_str(), auth.route.line, auth.uri.as_str()), ("sso", 3, "/"));
    assert_eq!(auth.copy_headers, ["remote-user", "x-email"]);
    assert_eq!((&c.sites[0].routes[0].forward_auth, &c.sites[0].routes[1].forward_auth), (&AuthUse::Off, &AuthUse::Unset));
}

#[test]
fn what_it_cannot_be_is_an_error() {
    for (value, message) in [
        ("sso", "off"),
        ("{ uri: / }", "route"),
        ("{ route: \"a b\" }", "неверное имя маршрута"),
        ("{ route: sso, uri: check }", "неверный uri"),
        ("{ route: sso, uri: \"//evil.test/\" }", "неверный uri"),
        ("{ route: sso, uri: \"/a b\" }", "неверный uri"),
        ("{ route: sso, uri: \"/a\\r\\nx: y\" }", "неверный uri"),
        ("{ route: sso, copy_headers: [Host] }", "пишет сам прокси"),
        ("{ route: sso, copy_headers: [Transfer-Encoding] }", "пишет сам прокси"),
        ("{ route: sso, copy_headers: [\"a b\"] }", "неверное имя заголовка"),
        ("{ route: sso, copy_headers: [a, A] }", "уже назван"),
    ] {
        let errors = from_yaml(&config(value), "t.yaml").unwrap_err();
        assert!(errors.iter().any(|e| e.to_string().contains(message)), "{value}: {errors:?}");
    }
}
