//! `server_socket` of a route or a TCP listener, and `socket` of one server.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Action, Backend, Secret, ServerSocket, Source, TcpKeepAlive, Transparent};

/// The settings of the route and its servers, whose keys are `route`.
fn site(route: &str) -> Result<(ServerSocket, Vec<Backend>), String> {
    let c = from_yaml(&format!("sites:\n  a.test:\n    tls: off\n{route}"), "t.yaml").map_err(|e| e[0].to_string())?;
    let Action::Proxy(p) = c.sites[0].routes[0].action.clone() else { panic!("not a proxy") };
    Ok((p.server_socket, p.backends))
}

fn of_route(block: &str) -> Result<ServerSocket, String> {
    site(&format!("    to: \"10.0.0.1:80\"\n    server_socket: {block}\n")).map(|(s, _)| s)
}

#[test]
fn a_route_says_how_its_servers_are_reached() {
    let s = of_route("{source: 10.0.0.5, interface: eth1, namespace: blue, keepalive: {idle: 60s}, nolinger: true, tcp_user_timeout: 30s, tfo: true, congestion_control: bbr, tcp_md5: secret, socks4: \"127.0.0.1:1080\"}").unwrap();
    let want = ServerSocket {
        source: Some(Source { addr: "10.0.0.5:0".parse().unwrap(), ports: None }),
        transparent: None,
        interface: Some("eth1".into()),
        namespace: Some("blue".into()),
        keepalive: Some(TcpKeepAlive { idle: Some(Duration::from_secs(60)), ..Default::default() }),
        nolinger: true,
        tcp_user_timeout: Some(Duration::from_secs(30)),
        tfo: true,
        congestion_control: Some("bbr".into()),
        tcp_md5: Some(Secret("secret".into())),
        socks4: Some("127.0.0.1:1080".parse().unwrap()),
    };
    assert_eq!(s, want);
    let tcp = from_yaml("tcp:\n  - listen: \":5432\"\n    to: \"10.0.0.1:5432\"\n    server_socket: {tfo: true}\n", "t.yaml").unwrap();
    assert_eq!(tcp.tcp[0].pool.server_socket, ServerSocket { tfo: true, ..Default::default() });
}

/// SOCKS4 has no way to say an IPv6 address: such a server is told of when the configuration is read.
#[test]
fn a_socks4_proxy_leads_to_servers_of_ipv4() {
    let servers = |list: &str| site(&format!("    to: [{list}]\n    server_socket: {{socks4: \"[::1]:1080\"}}\n"));
    let (_, both) = servers("\"10.0.0.1:80\", app.local:80, {addr: \"[2001:db8::1]:80\", socket: {socks4: off}}").unwrap();
    assert_eq!(both[2].own_socket.as_ref().unwrap().socks4, None);
    for wrong in ["\"[2001:db8::1]:80\"", "{addr: \"[2001:db8::1]:80\", weight: 2}"] {
        assert!(servers(wrong).unwrap_err().contains("IPv4"), "{wrong}");
    }
    for wrong in ["127.0.0.1", "127.0.0.1:0", "0.0.0.0:1080", "proxy.local:1080", ""] {
        assert!(of_route(&format!("{{socks4: \"{wrong}\"}}")).unwrap_err().contains("socks4"), "{wrong}");
    }
}

#[test]
fn a_source_is_an_address_and_maybe_ports() {
    let source = |text: &str| of_route(&format!("{{source: \"{text}\"}}")).map(|s| s.source.unwrap());
    let of = |addr: &str, ports| Ok(Source { addr: addr.parse().unwrap(), ports });
    assert_eq!(source("10.0.0.5:4000"), of("10.0.0.5:4000", None));
    assert_eq!(source("10.0.0.5:10000-20000"), of("10.0.0.5:0", Some((10_000, 20_000))));
    assert_eq!(source("2001:db8::5"), of("[2001:db8::5]:0", None));
    assert_eq!(source("[2001:db8::5]:5-5"), of("[2001:db8::5]:0", Some((5, 5))));
    for wrong in ["app.local", "10.0.0.5:20000-10000", "10.0.0.5:0-9", "10.0.0.5:1-70000", "10.0.0.5-10.0.0.9", ""] {
        assert!(source(wrong).unwrap_err().contains("source"), "{wrong}");
    }
}

#[test]
fn a_server_sees_the_address_of_the_client_or_what_a_format_gives() {
    let shown = |text: &str| of_route(&format!("{{transparent: \"{text}\"}}")).map(|s| s.transparent);
    assert_eq!(shown("clientip"), Ok(Some(Transparent::ClientIp)));
    assert_eq!(shown("client"), Ok(Some(Transparent::Client)));
    assert_eq!(shown("192.0.2.7"), Ok(Some(Transparent::Address("192.0.2.7:0".parse().unwrap()))));
    assert_eq!(shown("%[req.hdr_ip(x-real-ip)]"), Ok(Some(Transparent::Format("%[req.hdr_ip(x-real-ip)]".into()))));
    assert_eq!(shown("off"), Ok(None));
    for wrong in ["clients", "0.0.0.0", "[::]:80", "224.0.0.1"] {
        assert!(shown(wrong).unwrap_err().contains("clientip"), "{wrong}");
    }
}

#[test]
fn a_server_differs_from_its_route_in_what_it_says() {
    let (route, servers) = site(
        "    to:\n      - 10.0.0.1:80\n      - {addr: \"10.0.0.2:80\", socket: {source: 10.0.0.9, keepalive: false, transparent: \"off\"}}\n    \
         server_socket: {source: 10.0.0.5, transparent: clientip, keepalive: true, tfo: true}\n",
    )
    .unwrap();
    assert_eq!(servers[0].socket_as(&route), &route);
    let own = servers[1].socket_as(&route);
    assert_eq!(own.source.unwrap().addr.to_string(), "10.0.0.9:0");
    assert_eq!((&own.transparent, &own.keepalive, own.tfo), (&None, &None, true));
}

#[test]
fn it_belongs_to_a_route_with_servers() {
    let e = from_yaml("sites:\n  a.test:\n    server_socket: {tfo: true}\n    routes:\n      - to: \"10.0.0.1:80\"\n", "t.yaml").unwrap_err();
    assert!(e[0].to_string().contains("\"server_socket\" задаётся в маршруте"), "{}", e[0]);
    assert!(of_route("{sorce: 10.0.0.5}").unwrap_err().contains("source"));
}

/// As for a server that joins a backend: its address comes with all that belongs to it.
#[test]
fn what_is_not_said_is_as_in_the_base() {
    let of = |block: &str| of_route(block).unwrap();
    let base = of("{source: 10.0.0.5, transparent: client, keepalive: true, tcp_user_timeout: 5s}");
    let joined = of("{source: 10.0.0.9, tfo: true}").or(&base);
    assert_eq!(joined, of("{source: 10.0.0.9, keepalive: true, tcp_user_timeout: 5s, tfo: true}"));
    let base = of("{source: 10.0.0.5, congestion_control: bbr, tcp_md5: secret}");
    assert_eq!(of("{nolinger: true}").or(&base), ServerSocket { nolinger: true, ..base });
}
