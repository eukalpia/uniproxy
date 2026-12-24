//! `source`, `tfo` and `tcp-ut` of servers, keep-alive and `option nolinger` of both sides.

use crate::common::{fail, ok};
use std::time::Duration;
use uniproxy_config::model::*;

fn http(front: &str, back: &str, servers: &str) -> String {
    format!(
        "frontend web\n    bind :8080\n    mode http\n{front}    default_backend app\nbackend app\n    mode http\n{back}{servers}"
    )
}

const ONE: &str = "    server s1 10.0.0.1:80\n";

fn route(cfg: &Config) -> &Proxy {
    let Action::Proxy(p) = &cfg.sites[0].routes[0].action else { panic!("{cfg:?}") };
    p
}

fn socket_of(back: &str) -> ServerSocket {
    route(&ok(&http("", back, ONE)).0).server_socket.clone()
}

fn source(addr: &str) -> Option<Source> {
    Some(Source { addr: addr.parse().unwrap(), ports: None })
}

#[test]
fn source_of_a_backend_is_for_its_route() {
    let of = |line: &str| socket_of(&format!("    source {line}\n"));
    let plain = ServerSocket::default();
    assert_eq!(of("10.0.0.5"), ServerSocket { source: source("10.0.0.5:0"), ..plain.clone() });
    assert_eq!(of("ipv4@10.0.0.5:4000"), ServerSocket { source: source("10.0.0.5:4000"), ..plain.clone() });
    assert_eq!(of("2001:db8::5"), ServerSocket { source: source("[2001:db8::5]:0"), ..plain.clone() });
    // Any address: the rest says all.
    assert_eq!(of("0.0.0.0 usesrc clientip"), ServerSocket { transparent: Some(Transparent::ClientIp), ..plain.clone() });
    assert_eq!(of("0.0.0.0 interface eth1"), ServerSocket { interface: Some("eth1".into()), ..plain.clone() });
    let all = of("10.0.0.5 usesrc client interface eth1");
    assert_eq!((all.source, all.transparent, all.interface), (source("10.0.0.5:0"), Some(Transparent::Client), Some("eth1".into())));
    assert_eq!(of("* usesrc 192.0.2.7:99").transparent, Some(Transparent::Address("192.0.2.7:99".parse().unwrap())));
}

#[test]
fn a_header_may_name_the_client() {
    let of = |arg: &str| socket_of(&format!("    source 0.0.0.0 usesrc {arg}\n")).transparent;
    let format = |text: &str| Some(Transparent::Format(text.into()));
    assert_eq!(of("hdr_ip(x-forwarded-for)"), format("%[req.hdr_ip(x-forwarded-for,-1)]"));
    assert_eq!(of("hdr_ip(x-forwarded-for,2)"), format("%[req.hdr_ip(x-forwarded-for,2)]"));
    for wrong in ["hdr_ip(x-forwarded-for,0)", "hdr_ip(x-forwarded-for,-11)", "hdr_ip()", "nobody", "192.0.2.7:1-9"] {
        let diags = fail(&http("", &format!("    source 0.0.0.0 usesrc {wrong}\n"), ONE));
        assert!(diags.iter().any(|d| d.message.contains("usesrc")), "{wrong}: {diags:?}");
    }
    let tcp = "listen db\n    bind :5432\n    mode tcp\n    source 0.0.0.0 usesrc hdr_ip(x)\n    server s1 10.0.0.1:5432\n";
    assert!(fail(tcp).iter().any(|d| d.message.contains("заголовков")));
}

/// A section does not add to the `source` of the defaults, it replaces it; a server likewise that
/// of its backend.
#[test]
fn the_nearest_source_counts() {
    let defaults = "defaults\n    source 10.0.0.5 usesrc clientip\n";
    let text = format!("{defaults}{}", http("", "    source 10.0.0.6\n", ONE));
    assert_eq!(route(&ok(&text).0).server_socket, ServerSocket { source: source("10.0.0.6:0"), ..Default::default() });
    let servers = "    server s1 10.0.0.1:80\n    server s2 10.0.0.2:80 source 10.0.0.7:1000-2000 tcp-ut 5s tfo\n";
    let (cfg, _) = ok(&format!("{defaults}{}", http("", "", servers)));
    let p = route(&cfg);
    let of = |i: usize| p.backends[i].socket_as(&p.server_socket);
    assert_eq!((of(0).source, &of(0).transparent), (source("10.0.0.5:0"), &Some(Transparent::ClientIp)));
    let own = ServerSocket {
        source: Some(Source { addr: "10.0.0.7:0".parse().unwrap(), ports: Some((1000, 2000)) }),
        tcp_user_timeout: Some(Duration::from_secs(5)),
        tfo: true,
        ..Default::default()
    };
    assert_eq!(*of(1), own);
}

#[test]
fn what_all_servers_say_is_for_the_route() {
    let servers = "    default-server tfo tcp-ut 5s source 10.0.0.5\n    server s1 10.0.0.1:80\n    server s2 10.0.0.2:80\n";
    let (cfg, _) = ok(&http("", "", servers));
    let p = route(&cfg);
    assert!(p.server_socket.tfo && p.server_socket.source.is_some() && p.backends.iter().all(|b| b.own_socket.is_none()));
    let (cfg, _) = ok(&http("", "", &servers.replace("10.0.0.2:80", "10.0.0.2:80 no-tfo")));
    let p = route(&cfg);
    assert_eq!([0, 1].map(|i| p.backends[i].socket_as(&p.server_socket).tfo), [true, false]);
}

#[test]
fn packets_may_be_paced_and_signed() {
    let (cfg, _) = ok(&http("", "", "    default-server cc bbr\n    server s1 10.0.0.1:80 tcp-md5sig \"se cret\"\n"));
    let p = route(&cfg);
    let own = p.backends[0].socket_as(&p.server_socket);
    assert_eq!((own.congestion_control.as_deref(), &own.tcp_md5), (Some("bbr"), &Some(Secret("se cret".into()))));
    for wrong in ["cc", "cc a/b", "tcp-md5sig", &format!("tcp-md5sig {}", "x".repeat(81))] {
        let diags = fail(&http("", "", &format!("    server s1 10.0.0.1:80 {wrong}\n")));
        assert!(diags.iter().any(|d| d.message.contains(wrong.split(' ').next().unwrap()) && !d.message.contains("xxx")), "{wrong}: {diags:?}");
    }
}

#[test]
fn keep_alive_is_for_the_side_that_the_option_names() {
    let numbers = "    srvtcpka-cnt 3\n    srvtcpka-idle 60\n    srvtcpka-intvl 1500ms\n    clitcpka-idle 2m\n    clitcpka-cnt 0\n";
    let sides = |options: &str| {
        let text = format!("defaults\n{numbers}{options}{}", http("", "", ONE));
        let (cfg, diags) = ok(&text);
        assert!(!diags.iter().any(|d| d.message.contains("tcpka")), "{diags:?}");
        (cfg.listen.http_opts.keepalive.clone(), route(&cfg).server_socket.keepalive.clone())
    };
    let client = Some(TcpKeepAlive { idle: Some(Duration::from_secs(120)), ..Default::default() });
    let server = Some(TcpKeepAlive { idle: Some(Duration::from_secs(60)), interval: Some(Duration::from_secs(2)), count: Some(3) });
    assert_eq!(sides(""), (None, None));
    assert_eq!(sides("    option clitcpka\n"), (client.clone(), None));
    assert_eq!(sides("    option srvtcpka\n"), (None, server.clone()));
    assert_eq!(sides("    option tcpka\n"), (client, server));
    let (cfg, _) = ok(&format!("defaults\n    option tcpka\n    option nolinger\n{}", http("    no option clitcpka\n", "    no option nolinger\n", ONE)));
    assert_eq!((&cfg.listen.http_opts.keepalive, cfg.listen.http_opts.nolinger), (&None, true));
    let of_route = &route(&cfg).server_socket;
    assert_eq!((&of_route.keepalive, of_route.nolinger), (&Some(TcpKeepAlive::default()), false));
}

#[test]
fn both_sides_of_a_tcp_listener() {
    let (cfg, _) = ok("listen db\n    bind :5432\n    mode tcp\n    option tcpka\n    option nolinger\n    source 10.0.0.5\n    server s1 10.0.0.1:5432\n");
    let t = &cfg.tcp[0];
    assert!(t.listen_opts.keepalive.is_some() && t.listen_opts.nolinger);
    let want = ServerSocket { source: source("10.0.0.5:0"), keepalive: Some(TcpKeepAlive::default()), nolinger: true, ..Default::default() };
    assert_eq!(t.server_socket, want);
}

/// All that comes to a port has the options of its one listener.
#[test]
fn frontends_that_share_a_port_need_not_agree() {
    let front = |name: &str, host: &str, options: &str| {
        format!("frontend {name}\n    bind :8080\n    mode http\n{options}    acl h hdr(host) -i {host}\n    use_backend app if h\n")
    };
    let text = format!(
        "{}{}backend app\n    mode http\n{ONE}",
        front("a", "a.test", "    option nolinger\n"),
        front("b", "b.test", "    option clitcpka\n")
    );
    let (cfg, diags) = ok(&text);
    assert!(cfg.listen.http_opts.keepalive.is_some() && !cfg.listen.http_opts.nolinger);
    assert!(diags.iter().any(|d| d.message.contains("nolinger")), "{diags:?}");
}

#[test]
fn what_is_wrong_is_told() {
    for (back, what) in [
        ("    source\n", "нужен адрес"),
        ("    source backend.local\n", "IP-адрес"),
        ("    source /run/a.sock\n", "unix"),
        ("    source 10.0.0.5:9-1\n", "диапазон"),
        ("    source 10.0.0.5 usesrc\n", "без значения"),
        ("    source 10.0.0.5 via eth0\n", "неизвестный параметр \"via\""),
        ("    srvtcpka-idle soon\n", "srvtcpka-idle"),
        ("    srvtcpka-cnt x\n", "srvtcpka-cnt"),
        ("    clitcpka-cnt 3\n", "не допускается в секции backend"),
    ] {
        let diags = fail(&http("", back, ONE));
        assert!(diags.iter().any(|d| d.message.contains(what)), "{back}: {diags:?}");
    }
}
