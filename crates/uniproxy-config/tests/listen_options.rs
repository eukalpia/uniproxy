//! Socket options of listeners: the object form of `listen`, keep-alive, linger, bind
//! options, and PROXY protocol on HTTP listeners.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{AcceptProxy, Action, Address, Config, SaveSyn, Secret, TcpKeepAlive};

fn load(src: &str) -> Result<Config, String> {
    from_yaml(src, "t.yaml").map_err(|e| format!("{e:?}"))
}

fn http_listen(body: &str) -> Result<Config, String> {
    load(&format!("listen:\n  http: {body}\nsites:\n  a.test:\n    to: [\"10.0.0.1:80\"]\n"))
}

fn tcp_item(body: &str) -> Result<Config, String> {
    load(&format!("tcp:\n  - {body}\n    to: [\"10.0.0.1:5432\"]\n"))
}

#[test]
fn string_form_keeps_the_address_and_default_options() {
    let c = http_listen("\":8080\"").unwrap();
    assert_eq!(c.listen.http, Some(Address::Any { port: 8080 }));
    assert_eq!(c.listen.http_opts.backlog, None);
    assert!(!c.listen.http_opts.nolinger);
    assert_eq!(c.listen.http_opts.keepalive, None);
}

#[test]
fn object_form_decodes_every_bind_option() {
    let c = http_listen(
        "\n    address: \":8443\"\n    backlog: 4096\n    defer_accept: true\n    tfo: true\n    mss: 1400\n    \
         interface: eth0\n    v4v6: true\n    transparent: true\n    tcp_user_timeout: 30s\n    \
         keepalive: {idle: 2m, interval: 30s, count: 5}\n    nolinger: true\n    proxy_protocol: accept",
    )
    .unwrap();
    assert_eq!(c.listen.http, Some(Address::Any { port: 8443 }));
    let o = &c.listen.http_opts;
    assert_eq!(o.backlog, Some(4096));
    assert!(o.defer_accept && o.tfo && o.transparent && o.v4v6 && o.nolinger && o.proxy_protocol == AcceptProxy::All);
    assert!(!o.v6only);
    assert_eq!(o.mss, Some(1400));
    assert_eq!(o.interface.as_deref(), Some("eth0"));
    assert_eq!(o.tcp_user_timeout, Some(Duration::from_secs(30)));
    assert_eq!(
        o.keepalive,
        Some(TcpKeepAlive {
            idle: Some(Duration::from_secs(120)),
            interval: Some(Duration::from_secs(30)),
            count: Some(5),
        })
    );
}

/// The password is told to nobody, not even if it is wrong.
#[test]
fn packets_may_be_paced_and_signed() {
    let c = http_listen("{address: \":8080\", congestion_control: bbr, tcp_md5: the-password}").unwrap();
    let o = &c.listen.http_opts;
    assert_eq!((o.congestion_control.as_deref(), &o.tcp_md5), (Some("bbr"), &Some(Secret("the-password".into()))));
    assert!(!format!("{c:?}").contains("the-password"));
    let e = http_listen(&format!("{{address: \":8080\", tcp_md5: {}}}", "x".repeat(81))).unwrap_err();
    assert!(format!("{e:?}").contains("80") && !format!("{e:?}").contains("xxx"), "{e:?}");
    assert!(http_listen("{address: \":8080\", congestion_control: \"b br\"}").is_err());
    assert!(http_listen("{address: \"unix:/run/a.sock\", tcp_md5: secret}").is_err());
}

#[test]
fn the_first_packet_is_saved_from_the_header_that_is_named() {
    let saved = |value: &str| http_listen(&format!("{{address: \":8080\", save_syn: {value}}}")).map(|c| c.listen.http_opts.save_syn);
    assert_eq!(saved("ip"), Ok(Some(SaveSyn::Ip)));
    assert_eq!(saved("ethernet"), Ok(Some(SaveSyn::Ethernet)));
    assert_eq!(saved("off"), Ok(None));
    assert!(saved("tcp").unwrap_err().contains("save_syn"));
    let e = http_listen("{address: \"unix:/run/a.sock\", save_syn: ip}").unwrap_err();
    assert!(e.contains("save_syn"), "{e}");
}

#[test]
fn clients_can_be_asked_for_signs_of_life() {
    for address in [":8080", "unix:/run/a.sock"] {
        let c = http_listen(&format!("{{address: \"{address}\", idle_ping: 30s}}")).unwrap();
        assert_eq!(c.listen.http_opts.idle_ping, Some(Duration::from_secs(30)));
    }
    assert!(http_listen("{address: \":8080\", idle_ping: 0s}").is_err());
    let tcp = from_yaml("tcp:\n  - listen: {address: \":5432\", idle_ping: 30s}\n    to: \"10.0.0.1:5432\"\n", "c").unwrap_err();
    assert!(tcp.iter().any(|e| e.to_string().contains("idle_ping")), "{tcp:?}");
}

#[test]
fn keepalive_true_is_the_os_default_probing() {
    let c = http_listen("{address: \":8080\", keepalive: true}").unwrap();
    assert_eq!(c.listen.http_opts.keepalive, Some(TcpKeepAlive::default()));
}

#[test]
fn an_unknown_option_is_an_error_with_a_position() {
    let e = http_listen("{address: \":8080\", bogus: 1}").unwrap_err();
    assert!(e.contains("bogus"), "{e}");
}

#[test]
fn v4v6_and_v6only_contradict_each_other() {
    assert!(http_listen("{address: \":8080\", v4v6: true, v6only: true}").is_err());
}

#[test]
fn out_of_range_values_are_rejected() {
    assert!(http_listen("{address: \":8080\", backlog: 0}").is_err());
    assert!(http_listen("{address: \":8080\", mss: 10}").is_err());
    assert!(http_listen("{address: \":8080\", keepalive: {idle: 0s}}").is_err());
    assert!(http_listen("{address: \":8080\", keepalive: {count: 0}}").is_err());
    assert!(http_listen("{address: \":8080\", interface: \"this-name-is-too-long\"}").is_err());
    assert!(http_listen("{address: \":8080\", proxy_protocol: maybe}").is_err());
}

#[test]
fn the_object_form_needs_an_address() {
    assert!(http_listen("{backlog: 10}").is_err());
}

#[test]
fn tcp_listen_takes_the_object_form_too() {
    let c = tcp_item("listen: {address: \":5432\", backlog: 64, nolinger: true}").unwrap();
    assert_eq!(c.tcp[0].listen, Address::Any { port: 5432 });
    assert_eq!(c.tcp[0].listen_opts.backlog, Some(64));
    assert!(c.tcp[0].listen_opts.nolinger);
}

#[test]
fn tcp_listen_rejects_proxy_protocol_in_favour_of_accept_proxy() {
    let e = tcp_item("listen: {address: \":5432\", proxy_protocol: accept}").unwrap_err();
    assert!(e.contains("accept_proxy"), "{e}");
}

/// The rules for clients that have just come, of all the listeners of the sites.
#[test]
fn the_first_rules_and_their_acls_are_of_all_listeners() {
    let c = load(
        "listen:\n  http: \":8080\"\n  acls: { office: \"src 10.0.0.0/8\" }\n  tcp_request:\n    - \"connection reject if !office\"\n    \
         - \"session accept\"\nsites: { a.test: { to: \"10.0.0.1:80\" } }\n",
    )
    .unwrap();
    let rules: Vec<_> = c.listen.tcp_request.iter().map(|r| (r.text.as_str(), r.line)).collect();
    assert_eq!(rules, [("connection reject if !office", 5), ("session accept", 6)]);
    assert_eq!((c.listen.acls[0].name.as_str(), c.listen.acls[0].body.text.as_str()), ("office", "src 10.0.0.0/8"));
    // Without `listen` there are none.
    assert!(load("sites: { a.test: { to: \"10.0.0.1:80\" } }\n").unwrap().listen.tcp_request.is_empty());
}

#[test]
fn rules_on_the_first_packet_need_http3() {
    let with = |http3: &str| load(&format!("listen:\n{http3}  quic_initial:\n    - \"send-retry if {{ src 10.0.0.0/8 }}\"\nsites: {{ a.test: {{ to: \"10.0.0.1:80\" }} }}\n"));
    let c = with("  http3: on\n").unwrap();
    assert_eq!((c.listen.quic_initial[0].text.as_str(), c.listen.quic_initial[0].line), ("send-retry if { src 10.0.0.0/8 }", 4));
    for off in ["", "  http3: off\n"] {
        let e = with(off).unwrap_err();
        assert!(e.contains("listen.http3 выключен"), "{off:?}: {e}");
    }
}

#[test]
fn the_proxies_whose_header_counts_can_be_named() {
    let c = http_listen("{address: \":8080\", proxy_protocol: {from: [10.0.0.0/8, 192.0.2.7]}}").unwrap();
    let AcceptProxy::From(of_http) = &c.listen.http_opts.proxy_protocol else { panic!("{c:?}") };
    let c = tcp_item("listen: \":5432\"\n    accept_proxy: {from: [10.0.0.0/8, 192.0.2.7]}").unwrap();
    assert_eq!(c.tcp[0].accept_proxy, AcceptProxy::From(of_http.clone()));
    for (peer, taken) in [("10.9.9.9:1", true), ("192.0.2.7:1", true), ("192.0.2.8:1", false), ("[::1]:1", false)] {
        assert_eq!(c.tcp[0].accept_proxy.takes(peer.parse().unwrap()), taken, "{peer}");
    }
}

#[test]
fn proxy_protocol_from_needs_valid_networks_and_no_other_keys() {
    let e = http_listen("{address: \":8080\", proxy_protocol: {from: []}}").unwrap_err();
    assert!(e.contains("пуст"), "{e}");
    // Host bits set below the prefix: a typo for 10.0.0.0/8.
    let e = http_listen("{address: \":8080\", proxy_protocol: {from: [10.1.0.0/8]}}").unwrap_err();
    assert!(e.contains("10.1.0.0/8"), "{e}");
    assert!(http_listen("{address: \":8080\", proxy_protocol: {to: [10.0.0.0/8]}}").is_err());
    assert!(tcp_item("accept_proxy: {from: [10.0.0.0/8], extra: 1}").is_err());
}

/// Both are off unless they are asked for, and a word that is no answer is an error at its place.
#[test]
fn socket_stats_and_independent_sides_are_asked_for_by_name() {
    let c = http_listen("{address: \":8080\", socket_stats: true}").unwrap();
    assert!(c.listen.http_opts.socket_stats && !http_listen("\":8080\"").unwrap().listen.http_opts.socket_stats);
    let e = http_listen("{address: \":8080\", socket_stats: often}").unwrap_err();
    assert!(e.contains("line: 2, col: 42") && e.contains("true или false"), "{e}");

    let route = |body: &str| load(&format!("sites:\n  a.test:\n    routes:\n      - path: /x\n        to: \"10.0.0.1:80\"\n        timeouts: {body}\n"));
    let flags = |body: &str| {
        let c = route(body).unwrap();
        let Action::Proxy(p) = &c.sites[0].routes[0].action else { panic!("no proxy") };
        (p.timeouts.client_independent, p.timeouts.server_independent)
    };
    assert_eq!(flags("{idle: 5s}"), (false, false));
    assert_eq!(flags("{client_independent: true}"), (true, false));
    assert_eq!(flags("{server_independent: true}"), (false, true));
    let e = route("{server_independent: 5s}").unwrap_err();
    assert!(e.contains("line: 6, col: 40") && e.contains("true или false"), "{e}");

    let c = tcp_item("listen: \":5432\"\n    timeouts: {client_independent: true, server_independent: true}").unwrap();
    assert!(c.tcp[0].client_timeouts.client_independent && c.tcp[0].pool.timeouts.server_independent);
}

#[test]
fn a_network_namespace_is_a_name() {
    let c = http_listen("{address: \":8080\", namespace: blue}").unwrap();
    assert_eq!(c.listen.http_opts.namespace.as_deref(), Some("blue"));
    let c = load("sites:\n  a.test:\n    server_socket: {namespace: blue}\n    to: [\"10.0.0.1:80\", {addr: \"10.0.0.2:80\", socket: {namespace: red, tfo: true}}]\n").unwrap();
    let Action::Proxy(p) = &c.sites[0].routes[0].action else { panic!("no proxy") };
    let of: Vec<_> = p.backends.iter().map(|b| b.socket_as(&p.server_socket).namespace.clone()).collect();
    assert_eq!(of, [Some("blue".to_owned()), Some("red".to_owned())]);
    for name in ["../x", "a/b", "'..'", "''"] {
        let e = http_listen(&format!("{{address: \":8080\", namespace: {name}}}")).unwrap_err();
        assert!(e.contains("ip netns"), "{name}: {e}");
    }
}
