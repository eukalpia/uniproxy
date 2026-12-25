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

/// The proxy of all servers, or of one.
#[test]
fn servers_may_be_behind_a_socks4_proxy() {
    let of = |servers: &str| {
        let (cfg, _) = ok(&http("", "", servers));
        let p = route(&cfg);
        p.backends.iter().map(|b| b.socket_as(&p.server_socket).socks4.map(|a| a.to_string())).collect::<Vec<_>>()
    };
    let one = "    server s1 10.0.0.1:80 socks4 127.0.0.1:1080\n    server s2 10.0.0.2:80\n";
    assert_eq!(of(one), [Some("127.0.0.1:1080".into()), None]);
    let all = "    default-server socks4 ipv6@[::1]:1080\n    server s1 10.0.0.1:80\n    server s2 10.0.0.2:80 socks4 10.0.0.9:9\n";
    assert_eq!(of(all), [Some("[::1]:1080".into()), Some("10.0.0.9:9".into())]);
    for wrong in ["socks4", "socks4 127.0.0.1", "socks4 proxy.local:1080", "socks4 127.0.0.1:1-9", "socks4 *:1080"] {
        let diags = fail(&http("", "", &format!("    server s1 10.0.0.1:80 {wrong}\n")));
        assert!(diags.iter().any(|d| d.message.contains("socks4")), "{wrong}: {diags:?}");
    }
}

/// In HAProxy the checks go past the proxy of the server, unless `check-via-socks4` or the `connect`
/// of the check says otherwise.
#[test]
fn checks_go_past_the_proxy_unless_they_are_told_not_to() {
    let of = |back: &str, server: &str| {
        let (cfg, _) = ok(&http("", back, &format!("    server s1 10.0.0.1:80 check socks4 127.0.0.1:1080 {server}\n")));
        let h = route(&cfg).health.clone();
        (h.socks4, h.then.iter().map(|t| t.connect.socks4).collect::<Vec<_>>())
    };
    assert_eq!(of("", ""), (Some(false), vec![]));
    assert_eq!(of("", "check-via-socks4"), (None, vec![]));
    let connects = |first: &str, second: &str| {
        let send = "    tcp-check send PING\n    tcp-check expect string PONG\n";
        format!("    option tcp-check\n    tcp-check connect {first}\n{send}    tcp-check connect {second}\n{send}")
    };
    // A `connect` with options of its own does not look at the server's; `default` does.
    assert_eq!(of(&connects("port 81 via-socks4", "port 82"), ""), (Some(true), vec![Some(false)]));
    assert_eq!(of(&connects("port 81", "default via-socks4"), "check-via-socks4"), (Some(false), vec![Some(true)]));
    assert_eq!(of(&connects("default", "port 82 via-socks4"), ""), (Some(false), vec![Some(true)]));

    // Nothing is said of it where there is no such proxy.
    let (cfg, _) = ok(&http("", &connects("port 81 via-socks4", "port 82"), "    server s1 10.0.0.1:80 check\n"));
    assert_eq!(route(&cfg).health.socks4, None);
}

/// Of two servers one is behind a proxy: only its checks have to be told.
#[test]
fn a_server_without_a_proxy_has_nothing_to_go_past() {
    let (cfg, _) = ok(&http("", "", "    server s1 10.0.0.1:80 check socks4 127.0.0.1:1080\n    server s2 10.0.0.2:80 check\n"));
    let p = route(&cfg);
    let said = |i: usize| p.backends[i].check.as_ref().and_then(|c| c.socks4).or(p.health.socks4);
    assert_eq!((said(0), said(1)), (Some(false), None));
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
    assert_eq!(t.pool.server_socket, want);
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
