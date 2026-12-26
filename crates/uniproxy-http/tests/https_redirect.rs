use crate::support;

use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;

use support::*;
use uniproxy_http::{HttpOptions, HttpService, Worker, serve_http};
use uniproxy_rt as rt;

/// Plain HTTP for `yaml`, where the sites in `https` have HTTPS on port 8443.
fn plain_proxy(yaml: &str, https: &[&str]) -> SocketAddr {
    let cfg = uniproxy_config::from_yaml(yaml, "t.yaml").unwrap();
    let hosts: Vec<String> = https.iter().map(|h| h.to_string()).collect();
    let svc = HttpService::build(&cfg, HttpOptions::default(), |a| match a {
        uniproxy_config::model::Address::Ip(sa) => Ok(*sa),
        o => Err(format!("{o:?}")),
    })
    .unwrap()
    .with_https(&hosts, 8443);
    let l = uniproxy_rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let p = l.local_addr().unwrap();
    let w = Rc::new(Worker::new(Arc::new(svc), 0, None));
    rt::spawn(serve_http(uniproxy_rt::LocalAccept::Own(l), w));
    p
}

/// Without a host there is nowhere to redirect to: the redirect would be `https:////evil.com/`,
/// a Location that a browser reads as another host. The request is refused instead.
#[test]
fn https_redirect_without_a_host_is_refused() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = plain_proxy(&format!("sites:\n  \"*\":\n    to: [\"{}\"]\n", b.addr), &["*"]);
        let r = client(move || one(p, b"GET //evil.com/ HTTP/1.0\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 400, "{}", r.head);
        assert_eq!(r.header("location"), None);
        assert!(b.seen.borrow().is_empty(), "nothing reaches the backend");
    });
}

/// A host that is there still gets the redirect, to that host, and the path as it was.
#[test]
fn https_redirect_with_a_host_keeps_it() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = plain_proxy(&format!("sites:\n  \"*\":\n    to: [\"{}\"]\n", b.addr), &["*"]);
        let r = client(move || one(p, b"GET //evil.com/ HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        assert_eq!(r.status, 308);
        assert_eq!(r.header("location").as_deref(), Some("https://a.test:8443//evil.com/"));
    });
}

/// `*` is no path, and what CONNECT names is none: neither becomes a part of the host.
#[test]
fn https_redirect_takes_only_a_path_behind_the_host() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = plain_proxy(&format!("sites:\n  \"*\":\n    to: [\"{}\"]\n", b.addr), &["*"]);
        let ask = move |line: &'static str| client(move || one(p, format!("{line} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap());
        let star = ask("OPTIONS *").await;
        assert_eq!((star.status, star.header("location").as_deref()), (308, Some("https://a.test:8443")), "{}", star.head);
        let page = ask("OPTIONS /x?y").await;
        assert_eq!((page.status, page.header("location").as_deref()), (308, Some("https://a.test:8443/x?y")));
        let connect = ask("CONNECT a.test:443").await;
        assert_eq!((connect.status, connect.header("location")), (501, None), "{}", connect.head);
        assert!(b.seen.borrow().is_empty());
    });
}
