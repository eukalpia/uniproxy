//! `listen.more`: a request sees the sites of the address that it has come to and no others, whatever
//! it says of itself; and each address is a frontend of its own to the rules, the log, the limits and
//! the statistics.

use std::io::Write;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use uniproxy_buf::Buf;
use uniproxy_http::{Entrance, FrontId, HttpOptions, HttpService, TlsConfigs, Worker, serve_http, serve_https, serve_more};
use uniproxy_rt::{self as rt, LocalAccept, TcpListener, TcpStream};
use uniproxy_tls::{CertStore, RootsChoice, TlsClientStream, TlsParams, client_config, server_config_params};

use crate::api_more::api;
use crate::support::h2c;
use crate::support::*;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const INTERNAL: usize = 0;
const STATS: usize = 1;

/// One thread of a proxy with several addresses.
struct Doors {
    svc: Arc<HttpService>,
    worker: Rc<Worker>,
}

impl Doors {
    fn of(svc: Arc<HttpService>, log: Option<uniproxy_log::LogHandle>) -> Doors {
        Doors { worker: Rc::new(Worker::new(svc.clone(), 0, log.map(|l| vec![l]))), svc }
    }

    fn new(yaml: &str) -> Doors {
        Doors::of(service(yaml, HttpOptions::default()), None)
    }

    /// `listen.http`.
    fn main(&self) -> SocketAddr {
        let (accept, addr) = port();
        rt::spawn(serve_http(accept, self.worker.clone()));
        addr
    }

    /// The `i`-th of `listen.more`.
    fn more(&self, i: usize) -> SocketAddr {
        self.more_with(i, None)
    }

    fn more_with(&self, i: usize, tls: Option<TlsConfigs>) -> SocketAddr {
        let (accept, addr) = port();
        rt::spawn(serve_more(FrontId::more(i), accept, self.worker.clone(), tls.map(Arc::new), Entrance::default()));
        addr
    }
}

fn port() -> (LocalAccept, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    (LocalAccept::Own(l), addr)
}

/// A server that answers with its name.
fn named(name: &'static str) -> Backend {
    backend(move |_| ok(name))
}

const LISTEN: &str = "listen:\n  more:\n    internal: { address: \"127.0.0.1:1\" }\n    stats: { address: \"127.0.0.1:2\" }\n";

/// `a.test` is on the main address and on the internal one, each with a server of its own; `secret.test`
/// and `*.in.test` are on the internal one, and `*` is on the third.
fn sites(public: &Backend, internal: &Backend, stats: &Backend) -> String {
    let more = |key: &str, b: &Backend| site(&format!("\"{key}\""), b.addr);
    [
        LISTEN.to_owned(),
        "sites:\n".into(),
        site("a.test", public.addr),
        site("\"*.b.test\"", public.addr),
        more("a.test@internal", internal),
        more("secret.test@internal", internal),
        more("*.in.test@internal", internal),
        more("*@stats", stats),
    ]
    .concat()
}

fn said(r: &Resp) -> String {
    if r.status == 200 { String::from_utf8_lossy(&r.body).into_owned() } else { r.status.to_string() }
}

/// What says the one who gets this request.
fn asked(p: SocketAddr, request: &str) -> String {
    said(&one(p, request.as_bytes()).unwrap())
}

#[test]
fn no_host_leads_from_one_address_to_the_sites_of_another() {
    rt::block_on(async {
        let (public, internal, stats) = (named("public"), named("internal"), named("stats"));
        let doors = Doors::new(&sites(&public, &internal, &stats));
        let (main, inside, third) = (doors.main(), doors.more(INTERNAL), doors.more(STATS));
        client(move || {
            let get = |p, host: &str| asked(p, &format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"));
            for (host, of_main, of_internal) in [
                ("a.test", "public", "internal"),
                ("A.TEST.:80", "public", "internal"),
                ("x.b.test", "public", "404"),
                ("secret.test", "404", "internal"),
                ("SECRET.test:8080", "404", "internal"),
                ("secret.test.", "404", "internal"),
                ("x.in.test", "404", "internal"),
                ("a.test@internal", "400", "400"),
                ("secret.test@internal", "400", "400"),
                ("127.0.0.1", "404", "404"),
            ] {
                assert_eq!((get(main, host).as_str(), get(inside, host).as_str()), (of_main, of_internal), "{host}");
            }
            for host in ["a.test", "secret.test", "x.b.test", "whatever"] {
                assert_eq!(get(third, host), "stats", "{host}");
            }
            // An absolute target, and fields that other proxies believe.
            assert_eq!(asked(main, "GET http://secret.test/ HTTP/1.1\r\nHost: secret.test\r\nConnection: close\r\n\r\n"), "404");
            assert_eq!(asked(main, "GET http://secret.test/ HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"), "400");
            let fields = "X-Forwarded-Host: secret.test\r\nX-Host: secret.test\r\nForwarded: host=secret.test\r\nX-Forwarded-Port: 1\r\n";
            assert_eq!(asked(main, &format!("GET / HTTP/1.1\r\nHost: a.test\r\n{fields}Connection: close\r\n\r\n")), "public");
        })
        .await;
        assert!(stats.seen.borrow().iter().all(|s| s.header("x-forwarded-host").is_some()));
    });
}

/// Nor does the word of a proxy that is trusted, which says who the client is and not where it came to.
#[test]
fn a_trusted_proxy_does_not_choose_the_address() {
    rt::block_on(async {
        let (public, internal, stats) = (named("public"), named("internal"), named("stats"));
        let doors = Doors::new(&format!("trusted_proxies: [127.0.0.0/8]\n{}", sites(&public, &internal, &stats)));
        let main = doors.main();
        client(move || {
            let with = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-Host: secret.test\r\nX-Forwarded-For: 10.0.0.1\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n");
            assert_eq!((asked(main, &with("a.test")), asked(main, &with("secret.test"))), ("public".into(), "404".into()));
        })
        .await;
        assert!(internal.seen.borrow().is_empty());
    });
}

/// A client of HTTP/2 may ask for many hosts over one connection.
#[test]
fn no_authority_of_http2_leads_to_the_sites_of_another_address() {
    rt::block_on(async {
        let (public, internal, stats) = (named("public"), named("internal"), named("stats"));
        let doors = Doors::new(&sites(&public, &internal, &stats));
        let (main, inside) = (doors.main(), doors.more(INTERNAL));
        client(move || {
            for (p, answers) in [(main, ["public", "404", "404", "public"]), (inside, ["internal", "internal", "internal", "404"])] {
                for (host, expected) in ["a.test", "secret.test", "x.in.test", "x.b.test"].into_iter().zip(answers) {
                    let mut c = h2c::Client::connect(p);
                    // The first request is for a site that is there.
                    let first = c.send("GET", "a.test", "/", &[], None);
                    assert_eq!(c.read(first).status, 200);
                    let sid = c.send("GET", host, "/", &[], None);
                    let r = c.read(sid);
                    let said = if r.status == 200 { String::from_utf8(r.body).unwrap() } else { r.status.to_string() };
                    assert_eq!(said, expected, "{host}");
                }
            }
        })
        .await;
    });
}

/// A certificate for these names, and the PEM of both its parts.
fn cert(names: &[&str]) -> CertStore {
    let ck = rcgen::generate_simple_self_signed(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    CertStore::from_pem(ck.cert.pem().as_bytes(), ck.signing_key.serialize_pem().as_bytes()).unwrap()
}

/// Keys of tickets that all listeners share, as `tls.ticket_keys` gives them.
fn ticket_keys() -> Arc<uniproxy_tls::TicketKeys> {
    use base64::Engine;
    let line = |n: u8| base64::engine::general_purpose::STANDARD.encode([n; 80]);
    Arc::new(uniproxy_tls::TicketKeys::parse(&[line(1), line(2), line(3)].join("\n")).unwrap())
}

/// One request over TLS: what was said to it, and whether the client came back with a session.
async fn over_tls(p: SocketAddr, cfg: &Arc<uniproxy_tls::ClientConfig>, sni: &str, host: &str) -> (String, bool) {
    let tcp = TcpStream::connect(p).await.unwrap();
    let c = TlsClientStream::connect(tcp, ServerName::try_from(sni.to_owned()).unwrap(), cfg.clone()).await.unwrap();
    c.send_all(Buf::from_vec(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes())).await.0.unwrap();
    let (mut all, mut buf) = (Vec::new(), rt::buf_pool().get());
    loop {
        let (r, b) = c.recv(buf).await;
        buf = b;
        if !matches!(r, Ok(n) if n > 0) {
            break;
        }
        all.extend_from_slice(buf.as_slice());
        buf.clear();
    }
    let text = String::from_utf8_lossy(&all).into_owned();
    let status = text[9..12].to_owned();
    let body = text.split("\r\n\r\n").nth(1).unwrap_or_default().to_owned();
    (if status == "200" { body } else { status }, c.negotiated().unwrap().resumed)
}

/// Neither the name in the handshake, nor a certificate that is good for the sites of both addresses, nor
/// a session that was begun at the other address.
#[test]
fn no_handshake_leads_to_the_sites_of_another_address() {
    rt::block_on(async {
        let (public, internal) = (named("public"), named("internal"));
        let yaml = format!(
            "listen:\n  more:\n    internal: {{ address: \"127.0.0.1:1\", tls: true }}\nsites:\n{}{}{}",
            site("a.test", public.addr),
            site("\"a.test@internal\"", internal.addr),
            site("\"secret.test@internal\"", internal.addr)
        );
        let doors = Doors::new(&yaml);
        let names = ["a.test", "secret.test"];
        let tls = |at: Option<&str>| {
            let params = TlsParams { ticket_keys: Some(ticket_keys()), tickets_at: at.map(Arc::from), ..TlsParams::default() };
            TlsConfigs::new(server_config_params(Arc::new(cert(&names)), &[b"http/1.1"], &params, None).unwrap())
        };
        let (accept, main) = port();
        rt::spawn(serve_https(accept, doors.worker.clone(), Arc::new(tls(None))));
        let inside = doors.more_with(INTERNAL, Some(tls(Some("internal"))));

        let trusting = || client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"http/1.1"]).unwrap();
        for (p, sni, host, expected) in [
            (main, "a.test", "a.test", "public"),
            (main, "secret.test", "secret.test", "404"),
            // The name in the handshake is of no site here, so the site is not that of the handshake.
            (main, "secret.test", "a.test", "421"),
            (main, "a.test", "secret.test", "404"),
            (inside, "a.test", "a.test", "internal"),
            (inside, "secret.test", "secret.test", "internal"),
            (inside, "secret.test", "a.test", "421"),
        ] {
            assert_eq!(over_tls(p, &trusting(), sni, host).await.0, expected, "{sni} {host}");
        }
        for (first, second, said) in [(inside, main, ["internal", "public"]), (main, inside, ["public", "internal"])] {
            let one = trusting();
            assert_eq!(over_tls(first, &one, "a.test", "a.test").await, (said[0].into(), false));
            assert_eq!(over_tls(first, &one, "a.test", "a.test").await, (said[0].into(), true), "at home it is resumed");
            assert_eq!(over_tls(second, &one, "a.test", "a.test").await, (said[1].into(), false));
        }
    });
}

#[test]
fn sites_of_one_host_do_not_share_their_cache() {
    rt::block_on(async {
        let answer = |name: &'static str| backend(move |_| format!("HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: {}\r\n\r\n{name}", name.len()).into_bytes());
        let (public, internal) = (answer("public"), answer("internal"));
        let cached = |key: &str, b: &Backend| format!("{}    cache: {{ size: 1m }}\n", site(key, b.addr));
        let yaml = format!("listen:\n  more: {{ internal: \"127.0.0.1:1\" }}\nsites:\n{}{}", cached("a.test", &public), cached("\"a.test@internal\"", &internal));
        let doors = Doors::new(&yaml);
        let (main, inside) = (doors.main(), doors.more(INTERNAL));
        client(move || {
            let get = |p| asked(p, "GET /x HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
            for _ in 0..3 {
                assert_eq!((get(inside), get(main)), ("internal".into(), "public".into()));
            }
        })
        .await;
        assert_eq!((public.seen.borrow().len(), internal.seen.borrow().len()), (1, 1), "each has kept its own");
        // The runtime API calls them by the keys of the sites.
        let admin = admin_of(&doors.svc, Some(TOKEN));
        let shown = client(move || api(admin, "show cache", Some(TOKEN))).await;
        assert!(shown.contains("a.test@internal"), "{shown}");
    });
}

/// Only the main address answers an authority, sends clients on to HTTPS and tells them of HTTP/3.
#[test]
fn what_is_for_the_main_address_is_not_on_another() {
    rt::block_on(async {
        let (public, internal) = (named("public"), named("internal"));
        let yaml = format!("listen:\n  more: {{ internal: \"127.0.0.1:1\" }}\nsites:\n{}{}", site("a.test", public.addr), site("\"a.test@internal\"", internal.addr));
        let config = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap();
        let store = uniproxy_acme::ChallengeStore::new();
        store.insert("token", "token.key").unwrap();
        let address = |a: &uniproxy_config::model::Address| if let uniproxy_config::model::Address::Ip(ip) = a { Ok(*ip) } else { Err("?".to_owned()) };
        let svc = HttpService::build(&config, HttpOptions::default(), address).unwrap();
        let doors = Doors::of(Arc::new(svc.with_acme_challenges(store).with_https(&["a.test".into()], 443).with_http3(443)), None);
        let (main, inside) = (doors.main(), doors.more(INTERNAL));
        client(move || {
            let get = |p, path: &str| one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
            let challenge = "/.well-known/acme-challenge/token";
            assert_eq!(said(&get(main, challenge)), "token.key");
            assert_eq!(said(&get(inside, challenge)), "internal", "a path like any other");
            assert_eq!(get(main, "/").header("location").as_deref(), Some("https://a.test/"));
            let r = get(inside, "/");
            assert_eq!((said(&r).as_str(), r.header("alt-svc")), ("internal", None));
        })
        .await;
    });
}

#[test]
fn the_rules_and_the_log_know_the_address() {
    let format = "%f %ft %[fe_name] %[so_id] %[so_name] %[fe_conn] %[fe_conn(http)] %[fe_id] %lc %b %[be_name]";
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("listen-more-{}.log", std::process::id()));
    let logger = uniproxy_log::Logger::try_start(uniproxy_log::Sink::File(path.clone()), uniproxy_log::LogOptions::default()).unwrap();
    let (handle, written) = (logger.handle(), path.clone());
    rt::block_on(async move {
        let b = backend(|s| ok(&format!("{} {}", s.header("x-fe").unwrap_or_default(), s.header("x-port").unwrap_or_default())));
        let rules = "    http_request: [\"set-header x-fe %[fe_name]\", \"set-header x-port %[dst_port]\"]\n";
        let yaml = format!(
            "log: {{ format: \"{format}\" }}\nlisten:\n  more:\n    internal: {{ address: \"127.0.0.1:1\", id: 7, name: in }}\nsites:\n{}{rules}{}{rules}",
            site("a.test", b.addr),
            site("\"a.test@internal\"", b.addr)
        );
        let doors = Doors::of(service(&yaml, HttpOptions::default()), Some(handle));
        let (main, inside) = (doors.main(), doors.more(INTERNAL));
        client(move || {
            let get = |p| asked(p, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
            assert_eq!(get(main), format!("http {}", main.port()));
            assert_eq!(get(inside), format!("internal {}", inside.port()));
            assert_eq!(get(inside), format!("internal {}", inside.port()));
        })
        .await;
        logged(&written, 3).await;
    });
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        [
            "http http http 1 - 1 1 1 0 a.test a.test",
            "internal internal internal 7 in 1 0 3 0 a.test@internal a.test@internal",
            "internal internal internal 7 in 1 0 3 1 a.test@internal a.test@internal",
        ]
    );
}

/// Each address has its own rules, its own limits and its own counters.
#[test]
fn an_address_is_a_frontend_of_its_own() {
    rt::block_on(async {
        let (public, internal, stats) = (named("public"), named("internal"), named("stats"));
        let yaml = sites(&public, &internal, &stats).replace(
            "    internal: { address: \"127.0.0.1:1\" }\n    stats: { address: \"127.0.0.1:2\" }\n",
            "    internal: { address: \"127.0.0.1:1\", max_connections: 2 }\n    stats: { address: \"127.0.0.1:2\", acls: { me: \"src 127.0.0.1\" }, tcp_request: [\"connection reject if me\"] }\n",
        );
        let doors = Doors::new(&yaml);
        let (main, inside, third, admin) = (doors.main(), doors.more(INTERNAL), doors.more(STATS), admin_of(&doors.svc, Some(TOKEN)));
        let svc = doors.svc.clone();
        client(move || {
            assert!(turned_away(third));
            // Two rest on the internal address: the third one waits, and those of the main one do not.
            let get = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
            let mut open: Vec<_> = (0..2).map(|_| connect(inside)).collect();
            for s in &mut open {
                s.write_all(get).unwrap();
                assert_eq!(read_resp(s, &mut Vec::new(), false).unwrap().status, 200);
            }
            // (Those that rest make room after a while: this is about the numbers.)
            for _ in 0..5 {
                assert_eq!(one(main, get).unwrap().status, 200);
            }
            let run = |cmd: &str| api(admin, cmd, Some(TOKEN));
            let row = |name: &str| run("show stat").lines().find(|l| l.starts_with(&format!("{name},FRONTEND,"))).unwrap_or_else(|| panic!("{name}")).to_owned();
            let field = |name: &str, i: usize| row(name).split(',').nth(i).unwrap().to_owned();
            // scur, slim, stot; dreq.
            assert_eq!((field("internal", 4), field("internal", 6), field("internal", 7)), ("2".into(), "2".into(), "2".into()));
            assert_eq!((field("http", 7), field("stats", 10)), ("5".into(), "1".into()));
            assert_ne!(field("http", 27), field("internal", 27), "iid");
            assert_eq!(run("set maxconn frontend internal 50").trim(), "");
            assert_eq!(field("internal", 6), "50");
            assert_eq!(run("disable frontend internal").trim(), "");
            assert_eq!((field("internal", 17), field("http", 17)), ("STOP".into(), "OPEN".into()));
            let mut late = connect(inside);
            late.write_all(get).unwrap();
            late.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            assert!(read_resp(&mut late, &mut Vec::new(), false).is_none(), "it waits");
            assert_eq!(one(main, get).unwrap().status, 200);
            assert_eq!(run("enable frontend internal").trim(), "");
            late.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            assert_eq!(read_resp(&mut late, &mut Vec::new(), false).unwrap().status, 200);
            let metrics = String::from_utf8(one(admin, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap().body).unwrap();
            assert!(metrics.lines().any(|l| l.contains("requests_total") && l.contains("\"internal\"") && l.ends_with(" 3")), "{metrics}");
        })
        .await;
        let names: Vec<_> = svc.overview().frontends.iter().map(|g| g.name().to_owned()).collect();
        assert_eq!(names, ["http", "https", "internal", "stats"]);
    });
}

/// A route may be used by the sites of another address: it is one, with one set of servers.
#[test]
fn a_route_is_shared_by_its_name() {
    rt::block_on(async {
        let b = named("app");
        let yaml = format!(
            "listen:\n  more: {{ internal: \"127.0.0.1:1\" }}\nsites:\n  a.test:\n    routes:\n      - {{ name: app, to: \"{}\" }}\n  \"*@internal\":\n    routes:\n      - {{ use_route: app }}\n",
            b.addr
        );
        let doors = Doors::new(&yaml);
        let inside = doors.more(INTERNAL);
        assert_eq!(client(move || asked(inside, "GET / HTTP/1.1\r\nHost: any\r\nConnection: close\r\n\r\n")).await, "app");
        assert_eq!(doors.svc.overview().backends.len(), 1);
    });
}
