//! Options of one server of a route or a TCP listener.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn proxy_of(src: &str) -> Proxy {
    let c = match from_yaml(src, "config.yaml") {
        Ok(c) => c,
        Err(list) => panic!("expected Ok, got errors: {list:?}"),
    };
    match &c.sites[0].routes[0].action {
        Action::Proxy(p) => p.clone(),
        other => panic!("expected proxy, got {other:?}"),
    }
}

fn errors(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => panic!("expected errors for:\n{src}"),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

#[test]
fn send_proxy_is_per_server_and_off_by_default() {
    let p = proxy_of(
        "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        send_proxy: v2\n      - 10.0.0.2:8080\n",
    );
    assert_eq!(p.backends[0].send_proxy, ProxyProtocol::V2);
    assert_eq!(p.backends[1].send_proxy, ProxyProtocol::Off);
}

#[test]
fn send_proxy_v1_and_v2_only() {
    let p = proxy_of("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        send_proxy: v1\n");
    assert_eq!(p.backends[0].send_proxy, ProxyProtocol::V1);
    let e = errors("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        send_proxy: v3\n");
    assert!(e.iter().any(|m| m.contains("\"v3\"") && m.contains("off, v1, v2")), "{e:?}");
}

/// A server of a route with these options.
fn server(options: &str) -> String {
    format!("sites:\n  a.test:\n    to:\n      - {{ addr: 10.0.0.1:8080, {options} }}\n")
}

#[test]
fn a_websocket_can_be_kept_to_http1() {
    let of = |options: &str| proxy_of(&server(options)).backends[0].websocket_h1;
    assert!(of("http2: true, websocket: h1"));
    assert!(!of("http2: true, websocket: auto"));
    assert!(!of("http2: true"));
    let e = errors(&server("http2: true, websocket: h2"));
    assert!(e.iter().any(|m| m.contains("auto или h1")), "{e:?}");
}

#[test]
fn a_server_says_how_its_connections_are_kept() {
    let b = proxy_of(&server("http2: true, max_connections: 5, strict_max_connections: true, idle_ping: 30s, pool_name: \"%[req.hdr(x-user)]\"")).backends[0].clone();
    assert_eq!((b.strict_max_connections, b.idle_ping, b.pool_name.as_deref()), (true, Some(std::time::Duration::from_secs(30)), Some("%[req.hdr(x-user)]")));
    let b = proxy_of(&server("weight: 1")).backends[0].clone();
    assert_eq!((b.strict_max_connections, b.idle_ping, b.pool_name), (false, None, None));

    // What would do nothing is an error.
    for (options, what) in [("strict_max_connections: true", "max_connections"), ("idle_ping: 30s", "HTTP/2"), ("http2: true, idle_ping: 0s", "больше 0"), ("pool_name: \"\"", "pool_name")] {
        let e = errors(&server(options));
        assert!(e.iter().any(|m| m.contains(what)), "{options}: {e:?}");
    }
    let e = errors("tcp:\n  - listen: \":5432\"\n    to: [{ addr: \"10.0.0.1:5432\", pool_name: x }]\n");
    assert!(e.iter().any(|m| m.contains("pool_name")), "{e:?}");
}

#[test]
fn proxy_v2_says_what_the_header_has_besides_the_addresses() {
    let b = proxy_of(&server("proxy_v2: { send: [tls_cn, checksum], fields: { 0x20: \"%[src]\", 225: x } }")).backends[0].clone();
    let v2 = b.proxy_v2.unwrap();
    assert_eq!(b.send_proxy, ProxyProtocol::V2, "without a word about it");
    assert!(v2.tls && v2.tls_cn && v2.checksum, "the name is inside of the field on TLS");
    assert!(!v2.tls_cipher && !v2.cert_sig_alg && !v2.cert_key_alg && !v2.authority && !v2.unique_id);
    let fields: Vec<_> = v2.fields.iter().map(|(kind, f)| (*kind, f.text.as_str(), f.line)).collect();
    assert_eq!(fields, [(0x20, "%[src]", 4), (225, "x", 4)]);
    assert!(proxy_of(&server("send_proxy: v2, proxy_v2: { send: [authority] }")).backends[0].proxy_v2.is_some());
}

#[test]
fn a_proxy_v2_that_would_do_nothing_or_harm_is_an_error() {
    for (options, needle) in [
        ("send_proxy: v1, proxy_v2: { send: [tls] }", "версии 2"),
        ("send_proxy: off, proxy_v2: { send: [tls] }", "версии 2"),
        ("proxy_v2: {}", "пуст"),
        ("proxy_v2: { send: [] }", "пуст"),
        ("proxy_v2: { send: [ssl] }", "\"ssl\""),
        ("proxy_v2: { fields: { 0x03: x } }", "контрольную сумму"),
        ("proxy_v2: { fields: { 256: x } }", "\"256\""),
        ("proxy_v2: { fields: { 0x20: x, 32: y } }", "дважды"),
    ] {
        let e = errors(&server(options));
        assert!(e.iter().any(|m| m.contains(needle)), "{options}: {e:?}");
    }
}

#[test]
fn disabled_is_a_backend_option_off_by_default() {
    let p = proxy_of("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        disabled: true\n      - 10.0.0.2:8080\n");
    assert!(p.backends[0].disabled);
    assert!(!p.backends[1].disabled);
}

/// A TCP listener whose first server has `option`.
fn tcp(option: &str) -> String {
    format!("tcp:\n  - listen: \":5432\"\n    to:\n      - addr: 10.0.0.1:5432\n        {option}\n      - 10.0.0.2:5432\n")
}

#[test]
fn a_tcp_server_may_be_disabled_but_has_nothing_to_tell_clients_apart() {
    assert!(from_yaml(&tcp("disabled: true"), "config.yaml").unwrap().tcp[0].pool.backends[0].disabled);
    for option in ["redirect: \"https://a.test\"", "maxqueue: 5", "cookie: a"] {
        let e = errors(&tcp(option));
        assert!(e.iter().any(|m| m.contains("maxqueue") && m.contains("tcp")), "{option}: {e:?}");
    }
}

/// The key of the listener is for the servers that have none.
#[test]
fn send_proxy_of_a_tcp_listener_is_the_default_of_its_servers() {
    let of = |src: String| from_yaml(&src, "config.yaml").unwrap().tcp[0].pool.backends.iter().map(|b| b.send_proxy).collect::<Vec<_>>();
    use ProxyProtocol::{Off, V1, V2};
    assert_eq!(of(tcp("send_proxy: v2")), [V2, Off]);
    assert_eq!(of(tcp("weight: 1") + "    send_proxy: v1\n"), [V1, V1]);
    assert_eq!(of(tcp("send_proxy: off") + "    send_proxy: v1\n"), [Off, V1]);
}

#[test]
fn a_server_says_what_is_different_in_its_checks() {
    let check = "check: { port: 8008, addr: \"[::1]\", tls: true, send_proxy: false, socks4: false, sni: a.b, alpn: \"h2,imap\", reuse: true, every: 1s, timeout: 2s, fastinter: 3s, downinter: 4s, rise: 5, fall: 6 }";
    let of = |src: &str| from_yaml(src, "config.yaml").unwrap().tcp[0].pool.backends[0].check.clone();
    let secs = |n| Some(std::time::Duration::from_secs(n));
    let want = ServerCheck {
        off: false,
        base: None,
        base_name: None,
        observe: None,
        h2: None,
        error_limit: None,
        on_error: None,
        init_state: None,
        agent: None,
        port: Some(8008),
        addr: Some("::1".parse().unwrap()),
        tls: Some(true),
        send_proxy: Some(false),
        socks4: Some(false),
        sni: Some("a.b".into()),
        alpn: Some("h2,imap".into()),
        reuse: Some(true),
        every: secs(1),
        timeout: secs(2),
        fastinter: secs(3),
        downinter: secs(4),
        rise: Some(5),
        fall: Some(6),
    };
    assert_eq!(of(&tcp(check)), Some(want));
    assert_eq!(of(&tcp("check: off")), Some(ServerCheck { off: true, ..ServerCheck::default() }));
    assert_eq!(of(&tcp("weight: 2")), None);
}

#[test]
fn a_check_that_would_do_nothing_is_an_error() {
    let site = |option: &str, health: &str| format!("sites:\n  a.test:\n    health: {health}\n    to:\n      - 10.0.0.2:8080\n      - addr: 10.0.0.1:8080\n        {option}\n");
    for src in [tcp("check: { port: 1 }") + "    health: off\n", site("check: { port: 1 }", "off")] {
        let e = errors(&src);
        assert!(e.iter().any(|m| m.contains("check у сервера") && m.contains("health: off")), "{e:?}");
    }
    let e = errors(&site("track: b\n        check: { rise: 1 }", "{ path: /up }"));
    assert!(e.iter().any(|m| m.contains("check у сервера 2") && m.contains("track")), "{e:?}");
    for empty in ["check: {}", "check: { rise: 0 }", "check: { addr: example.com }", "check: { every: x }", "check: on"] {
        errors(&tcp(empty));
    }
    // Not checked at all is no contradiction.
    from_yaml(&(tcp("check: off") + "    health: off\n"), "config.yaml").unwrap();
}

/// Two routes: `ra` tracks `rb`, whose server `s2` has health checks (`health: {path: /up}`) or not.
fn two_routes(health_b: &str, track_a: &str) -> String {
    let health = if health_b.is_empty() { String::new() } else { format!("        health: {health_b}\n") };
    format!(
        "sites:\n  a.test:\n    routes:\n      - name: ra\n        to:\n          - addr: 10.0.0.1:8080\n            name: s1\n            track: \"{track_a}\"\n  b.test:\n    routes:\n      - name: rb\n        to:\n          - addr: 10.0.0.2:8080\n            name: s2\n{health}"
    )
}

#[test]
fn track_names_a_server_of_another_route_that_has_a_check() {
    let c = from_yaml(&two_routes("{path: /up}", "rb/s2"), "config.yaml").unwrap();
    let Action::Proxy(a) = &c.sites[0].routes[0].action else { panic!() };
    let t = a.backends[0].track.clone().expect("track");
    assert_eq!((t.route.as_deref(), t.server.as_str()), (Some("rb"), "s2"));
}

#[test]
fn track_errors_name_the_problem() {
    let e = errors(&two_routes("{path: /up}", "nope/s2"));
    assert!(e.iter().any(|m| m.contains("маршрута \"nope\" нет")), "{e:?}");
    let e = errors(&two_routes("{path: /up}", "rb/zz"));
    assert!(e.iter().any(|m| m.contains("нет сервера с name \"zz\"")), "{e:?}");
    let e = errors(&two_routes("{path: /up}", "ra/s1"));
    assert!(e.iter().any(|m| m.contains("самим собой")), "{e:?}");
}

#[test]
fn track_target_without_a_check_is_an_error() {
    // Routes check by default; `health: false` turns the check off.
    let e = errors(&two_routes("off", "rb/s2"));
    assert!(e.iter().any(|m| m.contains("нет проверки здоровья")), "{e:?}");
}

#[test]
fn track_chain_ends_at_a_check_and_loops_are_errors() {
    // ra -> rb (no check of its own, tracks rc), rc has the check: a chain, allowed.
    let chain = "sites:\n  a.test:\n    routes:\n      - name: ra\n        to:\n          - addr: 10.0.0.1:8080\n            name: s1\n            track: rb/s2\n  b.test:\n    routes:\n      - name: rb\n        to:\n          - addr: 10.0.0.2:8080\n            name: s2\n            track: rc/s3\n  c.test:\n    routes:\n      - name: rc\n        health: {path: /up}\n        to:\n          - addr: 10.0.0.3:8080\n            name: s3\n";
    assert!(from_yaml(chain, "config.yaml").is_ok());
    // Loop: ra/s1 tracks rb/s2, which tracks ra/s1.
    let loop_src = "sites:\n  a.test:\n    routes:\n      - name: ra\n        health: {path: /up}\n        to:\n          - addr: 10.0.0.1:8080\n            name: s1\n            track: rb/s2\n  b.test:\n    routes:\n      - name: rb\n        to:\n          - addr: 10.0.0.2:8080\n            name: s2\n            track: ra/s1\n";
    let e = errors(loop_src);
    assert!(e.iter().any(|m| m.contains("замыкается")), "{e:?}");
}

#[test]
fn route_names_are_unique_and_whom_a_server_tracks_is_there() {
    let dup = "sites:\n  a.test:\n    routes:\n      - name: r\n        to: 10.0.0.1:80\n  b.test:\n    routes:\n      - name: r\n        to: 10.0.0.2:80\n";
    assert!(errors(dup).iter().any(|m| m.contains("уже занято")));
    let tcp = "tcp:\n  - listen: \":5432\"\n    to:\n      - addr: 10.0.0.1:5432\n        track: rb/s2\n";
    assert!(errors(tcp).iter().any(|m| m.contains("маршрута \"rb\" нет")));
}

/// Routes of several listeners may have one name: a server means that of its own, then the site's.
#[test]
fn servers_of_tcp_track_and_are_tracked() {
    let load = |tcp: &str, site: &str| {
        from_yaml(&format!("sites:\n  a.test:\n    routes:\n      - name: web\n        to: [{{addr: \"10.0.0.1:80\", name: w1{site}}}]\n        health: {{path: /}}\ntcp:\n{tcp}"), "config.yaml")
    };
    let listener = |port: u16, more: &str| format!("  - listen: \":{port}\"\n    name: db\n    to: [{{addr: \"10.0.0.2:90\", name: d1{more}}}]\n");
    let c = load(&listener(90, ", track: web/w1"), "").unwrap();
    assert_eq!(c.tcp[0].name.as_deref(), Some("db"));
    assert_eq!(c.tcp[0].pool.backends[0].track.as_ref().map(|t| t.server.as_str()), Some("w1"));
    assert!(load(&listener(90, ""), ", track: db/d1").is_ok(), "a site may follow a listener, whose servers are checked by default");
    let of = |tcp: &str, site: &str| load(tcp, site).unwrap_err().iter().map(|e| e.to_string()).collect::<Vec<_>>();
    let e = of(&listener(90, ", track: web/w1"), ", track: db/d1");
    assert!(e.iter().any(|m| m.contains("замыкается")), "a loop through both: {e:?}");
    let e = of(&(listener(90, "") + "    health: off\n"), ", track: db/d1");
    assert!(e.iter().any(|m| m.contains("нет проверки здоровья")), "{e:?}");
    // The one of its own listener has no such server, and it is meant all the same.
    let own = "  - listen: \":91\"\n    name: x\n    to: [{addr: \"10.0.0.3:90\", track: web/w1}]\n    routes:\n      - name: web\n        to: [{addr: \"10.0.0.4:90\", name: other}]\n";
    let e = of(own, "");
    assert!(e.iter().any(|m| m.contains("нет сервера с name \"w1\"")), "{e:?}");
}

#[test]
fn maxqueue_is_a_backend_number_zero_by_default() {
    let p = proxy_of("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        maxqueue: 5\n      - 10.0.0.2:8080\n");
    assert_eq!((p.backends[0].maxqueue, p.backends[1].maxqueue), (5, 0));
}

#[test]
fn what_happens_to_the_sessions_when_a_server_goes_or_comes() {
    let of = |option: &str| format!("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        {option}\n");
    let b = &proxy_of(&of("on_marked_down: shutdown-sessions")).backends[0];
    assert!(b.shutdown_when_down && !b.shutdown_backups_when_up);
    let b = &proxy_of(&of("on_marked_up: shutdown-backup-sessions")).backends[0];
    assert!(!b.shutdown_when_down && b.shutdown_backups_when_up);
    assert!(errors(&of("on_marked_down: shutdown-backup-sessions"))[0].contains("shutdown-sessions"));
}

#[test]
fn max_reuse_is_per_server_and_minus_one_is_no_limit() {
    let p = proxy_of(
        "sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        max_reuse: 0\n      - addr: 10.0.0.2:8080\n        max_reuse: -1\n      - 10.0.0.3:8080\n",
    );
    assert_eq!(p.backends[0].max_reuse, Some(0));
    assert_eq!(p.backends[1].max_reuse, None);
    assert_eq!(p.backends[2].max_reuse, None);
    let e = errors("sites:\n  a.test:\n    to:\n      - addr: 10.0.0.1:8080\n        max_reuse: -2\n");
    assert!(e.iter().any(|m| m.contains("max_reuse")), "{e:?}");
}

#[test]
fn session_reuse_is_a_backend_tls_switch_on_by_default() {
    let on = proxy_of("sites:\n  a.test:\n    backend_tls:\n      verify: true\n    to:\n      - https://10.0.0.1:8443\n");
    assert!(on.backend_tls.session_reuse);
    let off = proxy_of("sites:\n  a.test:\n    backend_tls:\n      session_reuse: false\n    to:\n      - https://10.0.0.1:8443\n");
    assert!(!off.backend_tls.session_reuse);
}

#[test]
fn max_reuse_is_for_http2_as_well() {
    let p = proxy_of("sites:\n  a.test:\n    to:\n      - addr: h2c://10.0.0.1:8080\n        max_reuse: 2\n");
    assert_eq!((p.backends[0].max_reuse, p.backends[0].http2), (Some(2), true));
}

#[test]
fn a_redirect_of_a_server_is_a_whole_address() {
    let of = |options: &str| proxy_of(&server(options)).backends[0].redirect.clone();
    assert_eq!(of("redirect: \"https://img1.example.com:8443/files\""), Some("https://img1.example.com:8443/files".to_owned()));
    assert_eq!(of("weight: 2"), None);
    for bad in ["/files", "img1.example.com", "\"https://\"", "\"https://a b\"", "ftp://a.test"] {
        let e = errors(&server(&format!("redirect: {bad}")));
        assert!(e.iter().any(|m| m.contains("redirect")), "{bad}: {e:?}");
    }
}

#[test]
fn a_server_may_say_what_it_wants_of_its_name() {
    let servers = |to: &str| proxy_of(&format!("sites:\n  a.test:\n    to: [{to}]\n")).backends.clone();
    let b = servers("{addr: \"app.test:80\", resolve: {prefer: ipv6, networks: [10.0.0.0/8]}}, {addr: \"app.test:81\"}");
    let said = b[0].resolve.as_deref().unwrap();
    assert_eq!((said.prefer, said.networks.as_ref().map(Vec::len), said.distinct, said.apart.len()), (Some(IpFamily::V6), Some(1), Distinct::No, 0));
    assert_eq!(b[1].resolve, None);

    let b = servers("{addr: \"app.test:80\", resolve: {distinct: true}}, {addr: \"x.test:80\", resolve: {distinct: true}}, {addr: \"app.test:82\", resolve: {distinct: prefer}}, \"app.test:83\"");
    let apart = |i: usize| b[i].resolve.as_deref().unwrap().apart.clone();
    assert_eq!((apart(0), apart(1)), (vec![(80, false), (82, true)], vec![(80, false)]));
    assert_eq!(apart(2), apart(0));

    for (to, word) in [
        ("{addr: \"10.0.0.1:80\", resolve: {prefer: ipv4}}", "нет имени"),
        ("{addr: \"app.test:80\", resolve: {prefer: ipv5}}", "ipv5"),
        ("{addr: \"app.test:80\", resolve: {ignore_weight: true}}", "SRV"),
        ("{addr: \"app.test:80\", resolve: {distinct: maybe}}", "maybe"),
        ("{addr: \"app.test:80\", replicas: 3, resolve: {distinct: true}}", "replicas"),
    ] {
        let e = errors(&format!("sites:\n  a.test:\n    to: [{to}]\n"));
        assert!(e.iter().any(|m| m.contains(word)), "{to}: {e:?}");
    }
    assert!(servers("{addr: _http._tcp.app.test, resolve: {ignore_weight: true}}")[0].resolve.as_deref().unwrap().ignore_weight);
}
