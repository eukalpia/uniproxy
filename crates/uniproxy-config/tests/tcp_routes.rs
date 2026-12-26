//! Маршруты TCP-листенера: разбор, наследование от листенера и ошибки в конфигурации.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Balance, TcpListener};

fn load(src: &str) -> Result<uniproxy_config::model::Config, String> {
    from_yaml(src, "config.yaml").map_err(|list| list.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))
}

fn one_error(src: &str) -> String {
    match load(src) {
        Ok(_) => panic!("accepted:\n{src}"),
        Err(text) => text,
    }
}

fn listener(src: &str) -> TcpListener {
    load(src).expect("valid config").tcp.remove(0)
}

#[test]
fn routes_keep_their_order_name_condition_and_servers() {
    let t = listener(
        "tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: mail\n        if: \"{ req.ssl_sni -i mail.example.com }\"\n        to: [10.0.0.1:443]\n        balance: least-conn\n      - name: web\n        to: [10.0.0.2:443]\n",
    );
    assert_eq!(t.routes.len(), 2);
    assert_eq!(t.routes[0].name.as_deref(), Some("mail"));
    assert_eq!(t.routes[0].cond.as_ref().map(|c| c.text.as_str()), Some("if { req.ssl_sni -i mail.example.com }"));
    assert_eq!(t.routes[0].pool.backends.len(), 1);
    assert_eq!(t.routes[0].pool.balance, Balance::LeastConn);
    assert_eq!(t.routes[1].cond, None);
    assert_eq!(t.pool.backends.len(), 1);
}

#[test]
fn a_route_takes_what_it_does_not_set_from_the_listener() {
    let t = listener(
        "tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    balance: first\n    retries: 1\n    abort_on_close: true\n    stick: [\"match src\"]\n    send_proxy: v2\n    timeouts:\n      connect: 2s\n      idle: 7s\n      client: 9s\n    routes:\n      - name: mail\n        to: [10.0.0.1:443]\n",
    );
    let r = &t.routes[0].pool;
    assert_eq!(r.balance, t.pool.balance);
    assert_eq!(r.retries, 1);
    assert!(r.abort_on_close);
    assert!(r.stick.is_empty(), "stick names the pool's own ids: a route does not take it");
    assert_eq!(r.timeouts.connect, t.pool.timeouts.connect);
    assert_eq!(r.timeouts.idle, t.pool.timeouts.idle);
    assert_eq!(r.backends[0].send_proxy, uniproxy_config::model::ProxyProtocol::V2);
    assert_eq!(t.client_timeouts.client, Some(std::time::Duration::from_secs(9)));
}

#[test]
fn a_route_sets_its_own_keys_and_only_those() {
    let t = listener(
        "tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    retries: 1\n    routes:\n      - name: mail\n        to: [10.0.0.1:443]\n        retries: 5\n        timeouts:\n          connect: 1s\n",
    );
    assert_eq!(t.routes[0].pool.retries, 5);
    assert_eq!(t.routes[0].pool.timeouts.connect, std::time::Duration::from_secs(1));
    assert_eq!(t.pool.retries, 1);
}

#[test]
fn listener_without_to_needs_routes() {
    let t = listener("tcp:\n  - listen: \":443\"\n    routes:\n      - name: mail\n        to: [10.0.0.1:443]\n");
    assert!(t.pool.backends.is_empty());
    assert_eq!(t.routes.len(), 1);
    let text = one_error("tcp:\n  - listen: \":443\"\n");
    assert!(text.contains("нет серверов"), "{text}");
}

#[test]
fn route_names_are_unique_in_a_listener() {
    let text = one_error(
        "tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: mail\n        to: [10.0.0.1:443]\n      - name: mail\n        to: [10.0.0.2:443]\n",
    );
    assert!(text.contains("уже есть"), "{text}");
}

#[test]
fn a_route_without_to_is_an_error() {
    let text = one_error("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: mail\n");
    assert!(text.contains("to"), "{text}");
}

#[test]
fn a_listener_key_in_a_route_is_an_error_with_the_allowed_keys() {
    let text = one_error(
        "tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: mail\n        to: [10.0.0.1:443]\n        max_connections: 5\n",
    );
    assert!(text.contains("max_connections"), "{text}");
}

#[test]
fn client_timeouts_are_not_for_a_route() {
    let text = one_error(
        "tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: mail\n        to: [10.0.0.1:443]\n        timeouts:\n          client: 3s\n",
    );
    assert!(text.contains("client"), "{text}");
}

#[test]
fn a_route_use_server_must_name_one_of_its_own_servers() {
    let text = one_error(
        "tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: mail\n        to: [10.0.0.1:443]\n        use_server: [nope]\n",
    );
    assert!(text.contains("нет бэкенда"), "{text}");
}

#[test]
fn a_route_without_a_name_is_named_by_its_place() {
    let t = listener("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - to: [10.0.0.1:443]\n      - to: [10.0.0.2:443]\n");
    let names: Vec<_> = t.routes.iter().map(|r| r.name.clone()).collect();
    assert_eq!(names, [Some("1".to_string()), Some("2".to_string())]);
    let text = one_error("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: 2\n        to: [10.0.0.1:443]\n      - to: [10.0.0.2:443]\n");
    assert!(text.contains("уже есть"), "{text}");
}

#[test]
fn a_route_takes_neither_servers_nor_stick_nor_pins_from_the_listener() {
    let t = listener(
        "tcp:\n  - listen: \":443\"\n    to: [{addr: \"10.0.0.9:443\", name: s}]\n    stick: [\"match src\"]\n    use_server: [\"s if { src 1.1.1.1 }\"]\n    force_persist: [\"if { src 1.1.1.1 }\"]\n    persist: true\n    routes:\n      - to: [10.0.0.1:443]\n",
    );
    let r = &t.routes[0].pool;
    assert!(r.stick.is_empty() && r.use_server.is_empty() && r.force_persist.is_empty(), "{r:?}");
    assert!(r.persist, "persist is the listener's, as before");
}

#[test]
fn a_route_takes_unless_instead_of_if() {
    let t = listener("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - unless: \"{ src 10.0.0.0/8 }\"\n        to: [10.0.0.1:443]\n");
    assert_eq!(t.routes[0].cond.as_ref().map(|c| c.text.as_str()), Some("unless { src 10.0.0.0/8 }"));
    let text = one_error("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - if: \"{ src 1.1.1.1 }\"\n        unless: \"{ src 10.0.0.0/8 }\"\n        to: [10.0.0.1:443]\n");
    assert!(text.contains("if или unless"), "{text}");
}

#[test]
fn a_use_route_takes_the_named_route_and_has_no_pool_of_its_own() {
    let t = listener("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: mail\n        to: [10.0.0.1:443]\n      - if: \"{ src 10.9.9.9 }\"\n        use_route: mail\n");
    assert_eq!(t.routes[1].use_route.as_ref().map(|u| u.text.as_str()), Some("mail"));
    assert!(t.routes[1].pool.backends.is_empty());
}

#[test]
fn a_use_route_names_a_route_that_exists_and_has_servers() {
    let text = one_error("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: mail\n        use_route: web\n");
    assert!(text.contains("нет маршрута с именем"), "{text}");
    let text = one_error("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: a\n        use_route: b\n      - name: b\n        use_route: a\n");
    assert!(text.contains("сам берёт"), "{text}");
}

#[test]
fn a_use_route_with_servers_or_pool_keys_is_an_error() {
    let text = one_error("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: mail\n        to: [10.0.0.1:443]\n      - use_route: mail\n        balance: first\n");
    assert!(text.contains("пула нет"), "{text}");
}

#[test]
fn by_name_needs_a_name_and_a_format_is_kept_for_the_client() {
    let text = one_error("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - by_name: true\n        to: [10.0.0.1:443]\n");
    assert!(text.contains("by_name без name"), "{text}");
    let t = listener("tcp:\n  - listen: \":443\"\n    to: [10.0.0.9:443]\n    routes:\n      - name: a\n        by_name: only\n        to: [10.0.0.1:443]\n      - use_route: \"be_%[src]\"\n");
    assert_eq!(t.routes[0].by_name, uniproxy_config::model::ByName::Only);
    assert_eq!(t.routes[1].use_route.as_ref().map(|u| u.text.as_str()), Some("be_%[src]"));
}

#[test]
fn a_listener_or_a_route_may_ask_no_server() {
    use uniproxy_config::model::Instead;
    let load = |listener: &str, rest: &str| from_yaml(&format!("{rest}tcp:\n  - listen: \"127.0.0.1:1\"\n{listener}"), "t.yaml");
    let kinds = |listener: &str, rest: &str| {
        let config = load(listener, rest).unwrap_or_else(|e| panic!("{listener}: {e:?}"));
        config.tcp[0]
            .pools()
            .map(|p| match &p.instead {
                None => format!("{} servers", p.backends.len()),
                Some(Instead::Return(text)) => format!("return {}", text.text),
                Some(Instead::Pass(to)) => format!("pass {}", to.text),
            })
            .collect::<Vec<_>>()
    };
    let site = "sites:\n  a.test:\n    to: 1.2.3.4:80\n";
    let more = "listen:\n  http: off\n  more: { inside: \"127.0.0.1:2\" }\nsites:\n  a.test@inside:\n    to: 1.2.3.4:80\n";
    assert_eq!(kinds("    return: \"hi %[src]\"\n", ""), ["return hi %[src]"]);
    assert_eq!(kinds("    to: 1.2.3.4:5\n    routes:\n      - { if: \"{ src 10.0.0.1 }\", return: no }\n      - { pass: http }\n", site), ["1 servers", "return no", "pass http"]);
    assert_eq!(kinds("    pass: inside\n", more), ["pass inside"]);
    // What belongs to servers is for those of the routes.
    assert_eq!(kinds("    return: no\n    balance: first\n    routes: [{ if: \"{ src 10.0.0.1 }\", to: 1.2.3.4:5 }]\n", ""), ["return no", "1 servers"]);
    for (listener, rest, message) in [
        ("    return: a\n    to: 1.2.3.4:5\n", "", "вместе с return"),
        ("    return: a\n    balance: first\n", "", "вместе с return"),
        ("    return: a\n    pass: http\n", site, "return и pass"),
        ("    pass: http\n", "", "pass: нет адреса"),
        ("    pass: inside\n", site, "pass: нет адреса"),
        ("    pass: \"1.2.3.4:80\"\n", site, "pass: нет адреса"),
        ("    pass: https\n    tls: { cert: /a.pem }\n", site, "pass: у этого слушателя свой tls"),
        ("    routes: [{ name: a }]\n", "", "маршрут без to"),
        ("    balance: first\n", "", "нет серверов"),
    ] {
        let errors = load(listener, rest).unwrap_err();
        assert!(errors.iter().any(|e| e.to_string().contains(message)), "{listener}: {errors:?}");
    }
}
