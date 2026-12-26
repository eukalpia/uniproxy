//! `tracing`: the spans that reach a collector, and what the servers get.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_http::{HttpOptions, HttpService};
use uniproxy_rt as rt;

use crate::support::collector::{Collector, Got, Manner};
use crate::support::{Backend, backend, client, connect, front, ok, one, read_resp, service};

const SERVER: u64 = 2;
const CLIENT: u64 = 3;
const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT: &str = "00f067aa0ba902b7";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Proxy {
    addr: SocketAddr,
    svc: Arc<HttpService>,
}

fn start(yaml: &str) -> Proxy {
    let svc = service(yaml, HttpOptions::default());
    Proxy { addr: front(&svc, None), svc }
}

/// A site `a.test` to `b`, with `more` under it, traced into `c` with `block` in `tracing`.
fn traced(c: &Collector, block: &str, b: &Backend, more: &str) -> Proxy {
    start(&format!("{}sites:\n  a.test:\n    to: [\"{}\"]\n{more}", c.yaml(block), b.addr))
}

fn get(path: &str, extra: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{extra}\r\n").into_bytes()
}

async fn send(p: &Proxy, request: Vec<u8>) -> u16 {
    let addr = p.addr;
    client(move || one(addr, &request).unwrap().status).await
}

fn of_kind(spans: &[Got], kind: u64) -> Vec<&Got> {
    spans.iter().filter(|s| s.kind == kind).collect()
}

/// The `traceparent` that the backend got: trace id, parent id and flags.
fn parent_at(b: &Backend, n: usize) -> (String, String, String) {
    let value = b.seen.borrow()[n].header("traceparent").expect("a traceparent");
    assert_eq!(b.seen.borrow()[n].head.to_ascii_lowercase().matches("\ntraceparent:").count(), 1);
    let parts: Vec<&str> = value.split('-').collect();
    assert_eq!((parts.len(), parts[0]), (4, "00"), "{value}");
    (parts[1].to_owned(), parts[2].to_owned(), parts[3].to_owned())
}

#[test]
fn a_request_has_a_server_span_and_a_client_span_that_fit_together() {
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let b = backend(|_| ok("hello"));
        let p = traced(&c, "  service: edge\n  attributes: { deployment.environment: prod }\n  headers: { x-key: abc }\n", &b, "");
        assert_eq!(send(&p, get("/a/b?q=1", "")).await, 200);
        let spans = c.wait(&p.svc, 2).await;
        let (server, client) = (of_kind(&spans, SERVER)[0], of_kind(&spans, CLIENT)[0]);
        assert_eq!(server.trace_id, client.trace_id);
        assert!(server.parent.is_empty());
        assert_eq!(client.parent, server.span_id);
        assert_ne!(client.span_id, server.span_id);
        assert_eq!(parent_at(&b, 0), (hex(&server.trace_id), hex(&client.span_id), "01".to_owned()));
        assert_eq!(server.name, "GET a.test");
        assert_eq!(client.name, "GET");
        for (key, value) in [
            ("http.request.method", "GET"),
            ("url.scheme", "http"),
            ("url.path", "/a/b"),
            ("server.address", "a.test"),
            ("server.port", "80"),
            ("client.address", "127.0.0.1"),
            ("network.protocol.version", "1.1"),
            ("http.route", "a.test"),
            ("http.response.status_code", "200"),
        ] {
            assert_eq!(server.get(key), Some(value), "{key}: {server:?}");
        }
        assert_eq!(client.get("server.address"), Some("127.0.0.1"));
        assert_eq!(client.get("server.port"), Some(b.addr.port().to_string().as_str()));
        assert_eq!((client.get("url.path"), client.get("http.response.status_code")), (Some("/a/b"), Some("200")));
        assert_eq!((client.get("error.type"), client.status, server.status), (None, 0, 0));
        assert!(server.start <= client.start + 1_000_000 && client.end <= server.end + 1_000_000 && server.start > 1_700_000_000_000_000_000);
        assert_eq!(server.resource, [("service.name".to_owned(), "edge".to_owned()), ("deployment.environment".to_owned(), "prod".to_owned())]);
        assert_eq!((server.scope.as_str(), server.flags & 0xff), ("uniproxy", 1));
        let head = c.heard.lock().unwrap().heads[0].clone();
        assert!(head.starts_with("POST /v1/traces HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("content-type: application/x-protobuf\r\n") && head.contains("x-key: abc\r\n"), "{head}");
    });
}

#[test]
fn what_holds_secrets_is_not_sent() {
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = traced(&c, "", &b, "");
        let request = get("/p?token=SECRETQ", "Cookie: id=SECRETC\r\nAuthorization: Bearer SECRETA\r\nX-Api-Key: SECRETK\r\n");
        assert_eq!(send(&p, request).await, 200);
        c.wait(&p.svc, 2).await;
        let all = String::from_utf8_lossy(&c.heard.lock().unwrap().bytes).into_owned();
        assert!(all.contains("/p"), "the spans are there");
        for secret in ["SECRET", "token", "Cookie", "Bearer"] {
            assert!(!all.contains(secret), "{secret}");
        }
    });
}

#[test]
fn a_strangers_parent_gives_the_trace_but_not_the_decision() {
    let c = Collector::start(Manner::Takes);
    let incoming = |flags: &str| get("/", &format!("traceparent: 00-{TRACE}-{PARENT}-{flags}\r\ntracestate: rojo=1,congo=2\r\n"));
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        // The stranger says no, and is traced; says yes, and is not.
        let p = traced(&c, "", &b, "");
        send(&p, incoming("00")).await;
        let spans = c.wait(&p.svc, 2).await;
        let server = of_kind(&spans, SERVER)[0];
        assert_eq!((hex(&server.trace_id).as_str(), hex(&server.parent).as_str()), (TRACE, PARENT));
        assert_eq!(server.trace_state, "rojo=1,congo=2");
        assert_eq!(server.flags & 0x300, 0x300, "the parent is remote");
        assert_eq!(parent_at(&b, 0).2, "01");
        assert_eq!(b.seen.borrow()[0].header("tracestate").as_deref(), Some("rojo=1,congo=2"));

        let p = traced(&c, "  sample: off\n", &b, "");
        send(&p, incoming("01")).await;
        let (trace, parent, flags) = parent_at(&b, 1);
        assert_eq!((trace.as_str(), flags.as_str()), (TRACE, "00"));
        assert_ne!(parent, PARENT, "the proxy is the parent of what goes on");
        assert_eq!(b.seen.borrow()[1].header("tracestate").as_deref(), Some("rojo=1,congo=2"));
        p.svc.flush_traces(Duration::from_secs(2));
        assert_eq!(c.spans().len(), 2);
    });
}

#[test]
fn a_trusted_proxy_is_followed_and_trust_parent_says_whom() {
    let c = Collector::start(Manner::Takes);
    let incoming = |flags: &str| get("/", &format!("traceparent: 00-{TRACE}-{PARENT}-{flags}\r\ntracestate: a=1\r\n"));
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let with = |block: &str, top: &str| start(&format!("{top}{}sites:\n  a.test:\n    to: [\"{}\"]\n", c.yaml(block), b.addr));
        let trusted = "trusted_proxies: [127.0.0.1]\n";
        for (n, block, top, flags, expect) in [
            (0, "  sample: always\n", trusted, "00", "00"),
            (1, "  sample: off\n", trusted, "01", "01"),
            (2, "  sample: off\n  trust_parent: always\n", "", "01", "01"),
            (3, "  trust_parent: always\n", "", "00", "00"),
        ] {
            let p = with(block, top);
            send(&p, incoming(flags)).await;
            let (trace, _, got) = parent_at(&b, n);
            assert_eq!((trace.as_str(), got.as_str()), (TRACE, expect), "{n}");
        }
        let p = with("  trust_parent: never\n", trusted);
        send(&p, incoming("01")).await;
        assert_ne!(parent_at(&b, 4).0, TRACE);
        assert_eq!(b.seen.borrow()[4].header("tracestate"), None);
    });
}

#[test]
fn a_malformed_traceparent_starts_a_new_trace_without_its_state() {
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = traced(&c, "", &b, "");
        let two = format!("traceparent: 00-{TRACE}-{PARENT}-01\r\ntraceparent: 00-{TRACE}-{PARENT}-01\r\ntracestate: a=1\r\n");
        let wrong = format!("traceparent: 00-{}-{PARENT}-01\r\ntracestate: a=1\r\n", TRACE.to_uppercase());
        let zero = format!("traceparent: 00-{}-{PARENT}-01\r\ntracestate: a=1\r\n", "0".repeat(32));
        let bad_state = format!("traceparent: 00-{TRACE}-{PARENT}-01\r\ntracestate: nonsense\r\n");
        for (n, extra) in [two, wrong, zero].into_iter().enumerate() {
            assert_eq!(send(&p, get("/", &extra)).await, 200);
            assert_ne!(parent_at(&b, n).0, TRACE);
            assert_eq!(b.seen.borrow()[n].header("tracestate"), None);
        }
        send(&p, get("/", &bad_state)).await;
        assert_eq!(parent_at(&b, 3).0, TRACE);
        assert_eq!(b.seen.borrow()[3].header("tracestate"), None);
        let spans = c.wait(&p.svc, 8).await;
        assert!(of_kind(&spans, SERVER).iter().take(3).all(|s| s.parent.is_empty() && s.trace_state.is_empty()));
    });
}

#[test]
fn every_attempt_is_a_client_span_of_its_own() {
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let b0 = backend(|_| b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n".to_vec());
        let b1 = backend(|_| ok("b1"));
        let p = start(&format!(
            "{}sites:\n  a.test:\n    to: [\"{}\", \"{}\"]\n    balance: first\n    health: off\n    retry_on: [503]\n",
            c.yaml(""),
            b0.addr,
            b1.addr
        ));
        assert_eq!(send(&p, get("/", "")).await, 200);
        let spans = c.wait(&p.svc, 3).await;
        let server = of_kind(&spans, SERVER)[0];
        let clients = of_kind(&spans, CLIENT);
        assert_eq!(clients.len(), 2, "{spans:?}");
        let (first, second) = (clients[0], clients[1]);
        assert!(clients.iter().all(|s| s.parent == server.span_id && s.trace_id == server.trace_id));
        assert_ne!(first.span_id, second.span_id);
        assert_eq!((first.get("http.response.status_code"), first.get("error.type"), first.status), (Some("503"), Some("503"), 2));
        assert_eq!((first.get("http.request.resend_count"), second.get("http.request.resend_count")), (None, Some("1")));
        assert_eq!((second.status, server.status, server.get("http.response.status_code")), (0, 0, Some("200")));
        assert_eq!(parent_at(&b0, 0).1, hex(&first.span_id));
        assert_eq!(parent_at(&b1, 0).1, hex(&second.span_id));
    });
}

#[test]
fn a_server_that_cannot_be_reached_has_a_span_and_so_does_a_failed_request() {
    let c = Collector::start(Manner::Takes);
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    rt::block_on(async {
        let p = start(&format!("{}sites:\n  a.test:\n    to: [\"{dead}\"]\n    health: off\n    retries: 1\n    timeouts: {{ connect: 1s }}\n", c.yaml("")));
        assert_eq!(send(&p, get("/", "")).await, 503);
        let spans = c.wait(&p.svc, 3).await;
        let server = of_kind(&spans, SERVER)[0];
        assert_eq!((server.status, server.get("error.type")), (2, Some("503")));
        let clients = of_kind(&spans, CLIENT);
        assert_eq!(clients.len(), 2);
        assert!(clients.iter().all(|s| s.status == 2 && s.get("error.type") == Some("connect_error")), "{clients:?}");
    });
}

#[test]
fn a_body_that_is_still_on_its_way_has_its_spans() {
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let b = backend(|s| ok(&s.body.len().to_string()));
        let p = traced(&c, "", &b, "");
        let mut request = b"POST /up HTTP/1.1\r\nHost: a.test\r\nContent-Length: 200000\r\n\r\n".to_vec();
        request.resize(request.len() + 200_000, b'x');
        assert_eq!(send(&p, request).await, 200);
        let spans = c.wait(&p.svc, 2).await;
        let client = of_kind(&spans, CLIENT)[0];
        assert_eq!((client.get("http.response.status_code"), client.get("url.path"), client.status), (Some("200"), Some("/up"), 0));
        assert_eq!(parent_at(&b, 0).1, hex(&client.span_id));
    });
}

#[test]
fn a_share_of_the_requests_is_sampled_and_the_servers_are_told_which() {
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = traced(&c, "  sample: 0.5\n", &b, "");
        let addr = p.addr;
        client(move || {
            let (mut s, mut pending) = (connect(addr), Vec::new());
            for _ in 0..300 {
                s.write_all(&get("/", "")).unwrap();
                read_resp(&mut s, &mut pending, false).unwrap();
            }
        })
        .await;
        let sampled: Vec<String> = (0..300).map(|n| parent_at(&b, n)).filter(|p| p.2 == "01").map(|p| p.0).collect();
        assert!((90..=210).contains(&sampled.len()), "{}", sampled.len());
        let spans = c.wait(&p.svc, 2 * sampled.len()).await;
        assert_eq!(spans.len(), 2 * sampled.len(), "nothing of those that are not sampled");
        assert!(spans.iter().all(|s| sampled.contains(&hex(&s.trace_id))));
        assert_eq!(p.svc.trace_counts(), (spans.len() as u64, 0));
        // The connection to the collector is kept.
        assert!(c.connections.load(std::sync::atomic::Ordering::SeqCst) <= 4);
    });
}

#[test]
fn a_site_and_a_route_have_their_own_say() {
    let c = Collector::start(Manner::Takes);
    let incoming = format!("traceparent: 00-{TRACE}-{PARENT}-01\r\ntracestate: a=1\r\n");
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!(
            "{}sites:\n  a.test:\n    tracing: off\n    routes:\n      - {{ path: /on, to: [\"{b}\"], tracing: {{ sample: always }} }}\n      - {{ to: [\"{b}\"] }}\n  b.test:\n    routes:\n      - {{ path: /off, to: [\"{b}\"], tracing: off }}\n      - {{ to: [\"{b}\"] }}\n",
            c.yaml(""),
            b = b.addr
        );
        let p = start(&yaml);
        for (host, path) in [("a.test", "/x"), ("b.test", "/off"), ("a.test", "/on"), ("b.test", "/y")] {
            let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{incoming}\r\n").into_bytes();
            assert_eq!(send(&p, request).await, 200);
        }
        // Off: the fields of the client go on as they are.
        for n in [0, 1] {
            assert_eq!(parent_at(&b, n), (TRACE.to_owned(), PARENT.to_owned(), "01".to_owned()), "{n}");
        }
        for n in [2, 3] {
            assert_ne!(parent_at(&b, n).1, PARENT, "{n}");
        }
        let spans = c.wait(&p.svc, 4).await;
        assert_eq!(spans.len(), 4);
        assert_eq!(of_kind(&spans, SERVER).iter().map(|s| s.get("url.path").unwrap()).collect::<Vec<_>>(), ["/on", "/y"]);
    });
}

#[test]
fn replies_of_the_proxy_files_and_the_cache_have_a_server_span() {
    let c = Collector::start(Manner::Takes);
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("traced-files-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("f.txt"), "file").unwrap();
    rt::block_on(async {
        let b = backend(|_| b"HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: 6\r\n\r\ncached".to_vec());
        let yaml = format!(
            "{}sites:\n  a.test:\n    cache: {{ size: 1m }}\n    http_request:\n      - deny if {{ path /no }}\n    to: [\"{}\"]\n  f.test:\n    files: {{ root: {} }}\n",
            c.yaml(""),
            b.addr,
            root.display()
        );
        let p = start(&yaml);
        assert_eq!(send(&p, get("/no", "")).await, 403);
        assert_eq!(send(&p, b"GET /f.txt HTTP/1.1\r\nHost: f.test\r\n\r\n".to_vec()).await, 200);
        assert_eq!(send(&p, get("/c", "")).await, 200);
        assert_eq!(send(&p, get("/c", "")).await, 200);
        assert_eq!(b.seen.borrow().len(), 1, "the second came from the cache");
        let spans = c.wait(&p.svc, 5).await;
        let servers = of_kind(&spans, SERVER);
        assert_eq!(servers.iter().map(|s| (s.get("url.path").unwrap(), s.get("http.response.status_code").unwrap())).collect::<Vec<_>>(), [
            ("/no", "403"),
            ("/f.txt", "200"),
            ("/c", "200"),
            ("/c", "200")
        ]);
        assert_eq!(of_kind(&spans, CLIENT).len(), 1);
    });
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_fastcgi_application_gets_the_traceparent() {
    use crate::support::fcgi::{answer, app};
    let c = Collector::start(Manner::Takes);
    let a = app(|_| answer("\r\n"));
    rt::block_on(async {
        let p = start(&format!("{}sites:\n  a.test:\n    to: [\"{}\"]\n    fastcgi:\n      docroot: /srv/www\n", c.yaml(""), a.addr));
        assert_eq!(send(&p, get("/index.php", "")).await, 200);
        let spans = c.wait(&p.svc, 2).await;
        let client = of_kind(&spans, CLIENT)[0];
        let want = format!("00-{}-{}-01", hex(&client.trace_id), hex(&client.span_id));
        assert_eq!(a.last().get("HTTP_TRACEPARENT"), want);
    });
}

#[test]
fn http2_and_http3_clients_have_their_spans() {
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = traced(&c, "", &b, "");
        let addr = p.addr;
        let status = client(move || {
            let mut h2 = crate::support::h2c::Client::connect(addr);
            let stream = h2.send("GET", "a.test", "/two?s=1", &[], None);
            h2.read(stream).status
        })
        .await;
        assert_eq!(status, 200);
        // (A service has one worker per thread: the other listener has its own.)
        let over_quic = service(&format!("{}sites:\n  a.test:\n    to: [\"{}\"]\n", c.yaml(""), b.addr), HttpOptions::default());
        let q = crate::support::front3::front3(&over_quic, &["a.test"], None, uniproxy_quic::Settings::default());
        let h3 = crate::support::h3c::Client::connect(q, "a.test").await;
        assert_eq!(h3.read(h3.send("GET", "a.test", "/three", &[], None)).await.status, 200);
        c.wait(&p.svc, 2).await;
        let spans = c.wait(&over_quic, 4).await;
        let servers = of_kind(&spans, SERVER);
        let said = |n: usize| (servers[n].get("url.path").unwrap(), servers[n].get("network.protocol.version").unwrap(), servers[n].get("url.scheme").unwrap());
        assert_eq!([said(0), said(1)], [("/two", "2", "http"), ("/three", "3", "https")]);
        for (n, server) in servers.iter().enumerate() {
            assert_eq!(parent_at(&b, n).0, hex(&server.trace_id));
        }
    });
}

#[test]
fn the_ids_are_known_to_rules_and_log_lines() {
    let c = Collector::start(Manner::Takes);
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("traced-{}.log", std::process::id()));
    let logger = uniproxy_log::Logger::try_start(uniproxy_log::Sink::File(path.clone()), uniproxy_log::LogOptions::default()).unwrap();
    let yaml = format!(
        "{}log:\n  format: \"%[trace_id] %[span_id]\"\nsites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    http_request:\n      - return status 200 hdr x-trace %[trace_id]-%[span_id]\n",
        c.yaml("")
    );
    rt::block_on(async {
        let svc = service(&yaml, HttpOptions::default());
        let addr = front(&svc, Some(logger.handle()));
        let said = client(move || one(addr, &get("/", "")).unwrap().header("x-trace").unwrap()).await;
        let server = c.wait(&svc, 1).await[0].clone();
        assert_eq!(said, format!("{}-{}", hex(&server.trace_id), hex(&server.span_id)));
        crate::support::logged(&path, 1).await;
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim_end(), said.replace('-', " "));
    });
    let _ = std::fs::remove_file(path);
}

/// `n` requests on one connection; how long they took.
async fn many(p: &Proxy, n: usize) -> Duration {
    let addr = p.addr;
    let began = Instant::now();
    client(move || {
        let (mut s, mut pending) = (connect(addr), Vec::new());
        for _ in 0..n {
            s.write_all(&get("/", "")).unwrap();
            assert_eq!(read_resp(&mut s, &mut pending, false).unwrap().status, 200);
        }
    })
    .await;
    began.elapsed()
}

#[test]
fn a_collector_that_is_dead_silent_slow_or_refusing_delays_no_request() {
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let silent = Collector::start(Manner::Silent);
    let slow = Collector::start(Manner::Slow);
    let refusing = Collector::start(Manner::Refuses);
    for (addr, timeout) in [(dead, "200ms"), (silent.addr, "200ms"), (slow.addr, "2s"), (refusing.addr, "200ms")] {
        rt::block_on(async {
            let b = backend(|_| ok("x"));
            let p = start(&format!("tracing:\n  endpoint: http://{addr}/v1/traces\n  queue: 1000\n  timeout: {timeout}\nsites:\n  a.test:\n    to: [\"{}\"]\n", b.addr));
            let took = many(&p, 1500).await;
            assert!(took < Duration::from_secs(8), "{took:?}");
            // Everything of it is either taken (by the slow one) or counted as lost.
            let began = Instant::now();
            loop {
                p.svc.flush_traces(Duration::from_millis(100));
                let (sent, dropped) = p.svc.trace_counts();
                if sent + dropped == 3000 {
                    assert!(if addr == slow.addr { sent > 0 } else { sent == 0 }, "{sent} {dropped}");
                    break;
                }
                assert!(began.elapsed() < Duration::from_secs(20), "{sent} {dropped}");
                rt::sleep(Duration::from_millis(20)).await;
            }
        });
    }
}

#[test]
fn the_queue_has_a_bound_that_honest_use_does_not_reach() {
    let silent = Collector::start(Manner::Silent);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = traced(&silent, "  queue: 16\n  timeout: 30s\n", &b, "");
        many(&p, 100).await;
        assert_eq!(p.svc.trace_counts(), (0, 200 - 16));
        assert!(!p.svc.flush_traces(Duration::from_millis(100)), "a silent collector: the wait ends");
    });
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = traced(&c, "", &b, "");
        many(&p, 5000).await;
        c.wait(&p.svc, 10_000).await;
        assert_eq!(p.svc.trace_counts(), (10_000, 0));
    });
}

#[test]
fn what_is_queued_is_sent_at_the_end() {
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = traced(&c, "", &b, "");
        send(&p, get("/", "")).await;
        rt::sleep(Duration::from_millis(20)).await;
        assert!(c.spans().is_empty(), "they wait for others");
        let began = Instant::now();
        assert!(p.svc.flush_traces(Duration::from_secs(5)));
        assert!(began.elapsed() < Duration::from_millis(900));
        assert_eq!(c.spans().len(), 2);
    });
}

#[test]
fn an_https_collector_is_verified() {
    let made = rcgen::generate_simple_self_signed(["127.0.0.1".to_owned()]).unwrap();
    let ca = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("collector-ca-{}.pem", std::process::id()));
    std::fs::write(&ca, made.cert.pem()).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key.into())
            .unwrap(),
    );
    let c = Collector::over(Manner::Takes, move |s| Box::new(rustls::StreamOwned::new(rustls::ServerConnection::new(config.clone()).unwrap(), s)));
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let with = |more: &str| start(&format!("tracing:\n  endpoint: https://{}\n  timeout: 2s\n{more}sites:\n  a.test:\n    to: [\"{}\"]\n", c.addr, b.addr));
        // Nobody we know has signed this certificate.
        let p = with("");
        send(&p, get("/", "")).await;
        let began = Instant::now();
        while p.svc.trace_counts().1 < 2 && began.elapsed() < Duration::from_secs(10) {
            p.svc.flush_traces(Duration::from_secs(1));
            rt::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(p.svc.trace_counts(), (0, 2));
        assert!(c.spans().is_empty());
        let p = with(&format!("  ca: {}\n", ca.display()));
        send(&p, get("/", "")).await;
        assert_eq!(c.wait(&p.svc, 2).await.len(), 2);
    });
    let _ = std::fs::remove_file(&ca);
}

#[test]
fn a_server_of_http2_gets_the_traceparent_and_its_span_says_so() {
    use uniproxy_h2conn::Event;

    use crate::support::h2s::h2_backend;
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let b = h2_backend(|c, ev| {
            if let Some(Event::Request { stream, end_stream: true, .. }) = ev {
                c.answer(*stream, b"x");
            }
        });
        let p = start(&format!("{}sites:\n  a.test:\n    to: \"h2c://{}\"\n", c.yaml(""), b.addr));
        assert_eq!(send(&p, get("/", &format!("traceparent: 00-{TRACE}-{PARENT}-01\r\n"))).await, 200);
        let spans = c.wait(&p.svc, 2).await;
        let client = of_kind(&spans, CLIENT)[0];
        assert_eq!((client.get("network.protocol.version"), client.get("http.response.status_code")), (Some("2"), Some("200")));
        let seen = b.seen.borrow();
        let got: Vec<&str> = seen[0].headers.iter().filter(|(n, _)| n == "traceparent").map(|(_, v)| v.as_str()).collect();
        assert_eq!(got, [format!("00-{TRACE}-{}-01", hex(&client.span_id))]);
    });
}

#[test]
fn the_service_of_forward_auth_is_asked_within_the_trace() {
    let c = Collector::start(Manner::Takes);
    rt::block_on(async {
        let sso = backend(|_| ok(""));
        let b = backend(|_| ok("x"));
        let p = start(&format!(
            "{}sites:\n  a.test:\n    forward_auth: {{ route: sso }}\n    routes:\n      - {{ name: sso, path: /sso, to: [\"{}\"], forward_auth: off }}\n      - {{ to: [\"{}\"] }}\n",
            c.yaml("  trust_parent: never\n"),
            sso.addr,
            b.addr
        ));
        assert_eq!(send(&p, get("/", &format!("traceparent: 00-{TRACE}-{PARENT}-01\r\ntracestate: a=1\r\n"))).await, 200);
        let spans = c.wait(&p.svc, 2).await;
        let server = of_kind(&spans, SERVER)[0];
        assert_eq!(parent_at(&sso, 0), (hex(&server.trace_id), hex(&server.span_id), "01".to_owned()));
        assert_eq!(sso.seen.borrow()[0].header("tracestate"), None);
    });
}

#[test]
fn a_traceparent_that_a_rule_writes_is_the_one_that_goes_on() {
    let c = Collector::start(Manner::Takes);
    let ruled = format!("00-{TRACE}-{PARENT}-00");
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let p = traced(&c, "", &b, &format!("    http_request:\n      - set-header traceparent {ruled}\n"));
        send(&p, get("/", "")).await;
        assert_eq!(parent_at(&b, 0), (TRACE.to_owned(), PARENT.to_owned(), "00".to_owned()));
    });
}
