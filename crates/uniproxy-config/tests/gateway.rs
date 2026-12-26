//! Servers that speak uwsgi or SCGI.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(to: &str, more: &str) -> Result<Proxy, String> {
    let src = format!("sites:\n  a.test:\n    to: {to}\n{more}");
    let config = from_yaml(&src, "t.yaml").map_err(|e| e.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))?;
    Ok(config.sites[0].routes[0].action.proxy().unwrap().clone())
}

fn app(p: &Proxy) -> &FastcgiApp {
    match &p.fastcgi.as_ref().unwrap().source {
        FastcgiSource::Inline(app) => app,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_scheme_says_what_the_servers_speak() {
    let wsgi = AppProtocol::Uwsgi { modifier1: 0, modifier2: 0 };
    for (to, addr, protocol) in [
        ("\"uwsgi://app:3031\"", "app:3031", wsgi),
        ("\"uwsgi://10.0.0.1:3031/\"", "10.0.0.1:3031", wsgi),
        ("\"uwsgi+unix:/run/app.sock\"", "unix:/run/app.sock", wsgi),
        ("\"scgi://[::1]:4000\"", "[::1]:4000", AppProtocol::Scgi),
        ("{ addr: \"scgi+unix:/run/app.sock\", weight: 3 }", "unix:/run/app.sock", AppProtocol::Scgi),
    ] {
        let p = load(to, "").unwrap();
        assert_eq!((app(&p).protocol, app(&p).mount.as_deref()), (protocol, None), "{to}");
        assert_eq!(p.backends[0].addr, load(&format!("\"{addr}\""), "").unwrap().backends[0].addr, "{to}");
        assert!(!p.backends[0].tls && !p.backends[0].http2);
        // They would not understand a question in HTTP.
        assert_eq!((p.health.enabled, p.health.kind), (true, CheckKind::Tcp), "{to}");
    }
    assert!(load("app:3031", "").unwrap().fastcgi.is_none());
}

#[test]
fn the_block_says_where_it_is_mounted_and_what_it_is_told() {
    let p = load("[\"uwsgi://a:1\", { addr: \"uwsgi://b:1\", tls: true }]", "    uwsgi: { mount: /shop/app, modifier1: 30, modifier2: 1, set_param: [{ name: X, value: \"%[src]\", if: a }], acls: { a: \"path /a\" } }\n").unwrap();
    let app = app(&p);
    assert_eq!((app.protocol, app.mount.as_deref()), (AppProtocol::Uwsgi { modifier1: 30, modifier2: 1 }, Some("/shop/app")));
    assert_eq!((app.set_param[0].name.as_str(), app.acls[0].name.as_str(), p.backends[1].tls), ("X", "a", true));
}

#[test]
fn what_does_not_fit_together_is_an_error() {
    let u = "\"uwsgi://a:1\"";
    for (to, more, message) in [
        ("\"uwsgi://a\"", "", "3:9"),
        ("[\"uwsgi://a:1\", \"b:1\"]", "", "на одном протоколе"),
        ("[\"uwsgi://a:1\", \"scgi://b:1\"]", "", "на одном протоколе"),
        ("{ addr: \"uwsgi://a:1\", http2: true }", "", "на одном протоколе"),
        (u, "    fastcgi: { docroot: /srv }\n", "на одном протоколе"),
        (u, "    scgi: {}\n", "scgi: серверы маршрута говорят не scgi"),
        ("a:1", "    uwsgi: {}\n", "uwsgi: серверы маршрута говорят не uwsgi"),
        (u, "    health: { path: /up }\n", "HTTP-проверка"),
        (u, "    uwsgi: { mount: app }\n", "mount"),
        (u, "    uwsgi: { mount: /app/ }\n", "mount"),
        (u, "    uwsgi: { mount: / }\n", "mount"),
        (u, "    uwsgi: { mount: /a/../b }\n", "mount"),
        (u, "    uwsgi: { modifier1: 256 }\n", "modifier1"),
        (u, "    uwsgi: { docroot: /srv }\n", "неизвестный ключ"),
        (u, "    uwsgi: { set_param: [{ name: Content-Length, value: \"1\" }] }\n", "задаёт прокси"),
        ("\"scgi://a:1\"", "    scgi: { modifier1: 1 }\n", "неизвестный ключ"),
        ("\"scgi://a:1\"", "    scgi: { set_param: [{ name: SCGI, value: \"2\" }] }\n", "задаёт прокси"),
    ] {
        let errors = load(to, more).unwrap_err();
        assert!(errors.contains(message) && errors.contains("t.yaml:"), "{to} {more}: {errors}");
    }
    let tcp = from_yaml("tcp:\n  - listen: 127.0.0.1:1\n    to: \"uwsgi://a:1\"\n", "t.yaml").unwrap_err();
    assert!(tcp.iter().any(|e| e.to_string().contains("только для HTTP-маршрутов")), "{tcp:?}");
}
