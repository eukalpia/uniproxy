//! What a check calls the server in its `Host` when the configuration does not say it: a server that is
//! strict about it answers 400 to anything but a host and a port.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_buf::Buf;
use uniproxy_config::model::HealthCheck;
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_rt::{self as rt, TcpListener};

use crate::support::check_all;

/// `name[:port]` or `[v6][:port]`, and nothing else.
fn is_host(host: &str) -> bool {
    let (name, port) = match host.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((v6, port)) if v6.parse::<std::net::Ipv6Addr>().is_ok() => ("v6", port.strip_prefix(':')),
            _ => return false,
        },
        None => host.split_once(':').map_or((host, None), |(name, port)| (name, Some(port))),
    };
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._".contains(&b);
    !name.is_empty() && name.bytes().all(plain) && port.is_none_or(|p| p.parse::<u16>().is_ok())
}

/// An HTTP server that answers 400 unless the `Host` is one, and writes down what it was called.
fn strict(called: Rc<RefCell<Vec<String>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (Ok(_), buf) = s.recv(rt::buf_pool().get()).await else { continue };
            let head = String::from_utf8_lossy(buf.as_slice()).into_owned();
            let host = head.split("\r\n").find_map(|line| line.strip_prefix("host: ")).unwrap_or("").to_string();
            let status = if is_host(&host) { "200 OK" } else { "400 Bad Request" };
            called.borrow_mut().push(host);
            let _ = s.send_all(Buf::from_vec(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").into_bytes())).await;
        }
    });
    addr
}

/// Checks a server that the configuration has at `name` (`%` is its address) with the check that a
/// route has when nothing is said of it, but often. What it was called, and whether it is up after that.
fn called(name: &str, spec: impl Fn(Addrs) -> ServerSpec) -> (String, SocketAddr, bool) {
    rt::block_on(async {
        let all = Rc::new(RefCell::new(Vec::new()));
        let addr = strict(all.clone());
        let pool = Pool::with_limits(vec![spec(Addrs::named(name.replace('%', &addr.to_string()), vec![addr]))], Algo::RoundRobin);
        let often = HealthCheck { every: Duration::from_millis(5), fall: 1, ..HealthCheck::default() };
        rt::spawn(check_all(&pool, CheckParams::compile(&often, &AclSet::new()).unwrap()));
        while all.borrow().len() < 3 {
            rt::sleep(Duration::from_millis(2)).await;
        }
        let host = all.borrow()[0].clone();
        (host, addr, pool.servers()[0].is_up())
    })
}

#[test]
fn one_of_several_servers_of_a_name_is_called_by_the_name() {
    let (host, _, up) = called("app:8080/2", ServerSpec::new);
    assert_eq!(host, "app:8080");
    assert!(up);
}

#[test]
fn a_server_of_srv_records_is_called_by_its_address() {
    let (host, addr, up) = called("_http._tcp.app.service.consul/1", ServerSpec::new);
    assert_eq!(host, addr.to_string());
    assert!(up);
}

/// What the operator calls a server is for the log and the statistics.
#[test]
fn a_server_with_a_name_of_its_own_is_called_by_its_address() {
    let (host, addr, up) = called("%", |at| ServerSpec { name: Some("web 1".into()), ..ServerSpec::new(at) });
    assert_eq!(host, addr.to_string());
    assert!(up);
    let (host, ..) = called("app:8080/2", |at| ServerSpec { name: Some("web-1".into()), ..ServerSpec::new(at) });
    assert_eq!(host, "app:8080");
}

#[test]
fn what_a_place_is_called() {
    let at = |name: &str, list: &[&str]| {
        let addrs = Addrs::named(name, list.iter().map(|a| a.parse().unwrap()).collect());
        Pool::with_limits(vec![ServerSpec::new(addrs)], Algo::RoundRobin).servers()[0].authority()
    };
    assert_eq!(at("app:8080", &["10.0.0.1:8080"]), "app:8080");
    assert_eq!(at("10.0.0.1:80", &["10.0.0.1:80"]), "10.0.0.1:80");
    assert_eq!(at("[::1]:80", &["[::1]:80"]), "[::1]:80");
    assert_eq!(at("app:8080/17", &["10.0.0.9:8080"]), "app:8080");
    assert_eq!(at("web.default.svc/3", &["10.0.0.9:31000"]), "10.0.0.9:31000");
    let unix: uniproxy_addr::Addr = "unix:/run/app/8080".parse().unwrap();
    let unix = Pool::with_limits(vec![ServerSpec::new(Addrs::from(unix))], Algo::RoundRobin);
    assert_eq!(unix.servers()[0].authority(), "localhost", "a path is no host");
}
