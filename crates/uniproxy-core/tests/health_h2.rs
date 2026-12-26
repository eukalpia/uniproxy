//! HTTP/2 checks (`h2: true`) and the gRPC health check against a real HTTP/2 server (h2c): a
//! server that is healthy passes, one that is not fails, and the request has what the check said.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_core::announce::Introduction;
use uniproxy_core::health::{ChecksBuilder, run_checks};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::upstream::TlsBuilder;
use uniproxy_h2conn::{Connection, ErrorCode, Event, Fields, Settings};
use uniproxy_rt as rt;

/// What the server answers: status, body and trailers.
struct Answer {
    status: u16,
    body: Vec<u8>,
    trailers: Vec<(&'static [u8], &'static [u8])>,
}

/// What the server got: the request headers and its body.
type Got = (Fields, Vec<u8>);

/// An HTTP/2 server (h2c) that answers each request, once its body has come, with
/// `answer(request headers)`. What it got comes back on the channel.
fn h2_server(answer: impl Fn(&Fields) -> Answer + Send + 'static) -> (SocketAddr, Receiver<Got>) {
    h2_server_that(false, answer)
}

/// One that `leaves` says so (GOAWAY) before it answers.
fn h2_server_that(leaves: bool, answer: impl Fn(&Fields) -> Answer + Send + 'static) -> (SocketAddr, Receiver<Got>) {
    let l = StdListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for conn in l.incoming().flatten() {
            let mut sock = conn;
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let mut srv = Connection::server(Settings::default());
            let started = Instant::now();
            let mut inbuf = Vec::new();
            let mut read = [0u8; 16 * 1024];
            // A request waits for the end of its body before the answer.
            let mut waiting: std::collections::HashMap<u32, (Fields, Vec<u8>)> = std::collections::HashMap::new();
            loop {
                let out = srv.pending_output().to_vec();
                if !out.is_empty() && sock.write_all(&out).is_err() {
                    break;
                }
                srv.consume_output(out.len());
                while let Some(event) = srv.poll_event() {
                    match event {
                        Event::Request { stream, headers, end_stream } => {
                            if leaves {
                                srv.go_away(ErrorCode::NO_ERROR);
                            }
                            if end_stream {
                                finish(&mut srv, &tx, &answer, stream, headers, Vec::new());
                            } else {
                                waiting.insert(stream, (headers, Vec::new()));
                            }
                        }
                        Event::Data { stream, data, end_stream } => {
                            srv.consumed(stream, data.len());
                            if let Some((_, body)) = waiting.get_mut(&stream) {
                                body.extend_from_slice(&data);
                            }
                            let ended = if end_stream { waiting.remove(&stream) } else { None };
                            if let Some((headers, body)) = ended {
                                finish(&mut srv, &tx, &answer, stream, headers, body);
                            }
                        }
                        _ => {}
                    }
                }
                let n = match sock.read(&mut read) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                inbuf.extend_from_slice(&read[..n]);
                loop {
                    let now = started.elapsed().as_millis() as u64;
                    let Ok(used) = srv.feed(&inbuf, now) else { break };
                    inbuf.drain(..used);
                    if used == 0 || inbuf.is_empty() {
                        break;
                    }
                }
            }
        }
    });
    (addr, rx)
}

/// Sends the answer to one request and reports the request.
fn finish(srv: &mut Connection, tx: &mpsc::Sender<Got>, answer: &impl Fn(&Fields) -> Answer, stream: u32, headers: Fields, body: Vec<u8>) {
    let a = answer(&headers);
    let _ = tx.send((headers, body));
    let status = a.status.to_string();
    let _ = srv.send_headers(stream, &[(b":status", status.as_bytes()), (b"content-type", b"application/grpc")], a.body.is_empty() && a.trailers.is_empty());
    if !a.body.is_empty() {
        let _ = srv.send_data(stream, &a.body, a.trailers.is_empty());
    }
    if !a.trailers.is_empty() {
        let _ = srv.send_headers(stream, &a.trailers, true);
    }
}

fn header<'a>(fields: &'a Fields, name: &str) -> Option<&'a [u8]> {
    fields.get(name.as_bytes())
}

/// What the server got, without blocking the runtime that runs the check.
async fn got(rx: &Receiver<Got>) -> Got {
    let t = Instant::now();
    loop {
        if let Ok(f) = rx.try_recv() {
            return f;
        }
        assert!(t.elapsed() < Duration::from_secs(5), "the server got no request");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

async fn settle(limit: Duration, cond: impl Fn() -> bool, what: &str) {
    let t = Instant::now();
    while !cond() {
        assert!(t.elapsed() < limit, "{what}");
        rt::sleep(Duration::from_millis(5)).await;
    }
}

fn pool_of(src: &str) -> std::sync::Arc<Pool> {
    let l = uniproxy_config::from_yaml(src, "t.yaml").unwrap().tcp.remove(0);
    let acls = AclSet::new();
    let mut checks = ChecksBuilder::new(&l.pool.health, &l.pool.backend_tls, &acls).unwrap();
    let mut specs = Vec::new();
    for b in &l.pool.backends {
        checks.add(b, 1, &mut TlsBuilder::new(None)).unwrap();
        let uniproxy_config::model::Address::Ip(addr) = b.addr else { panic!("{b:?}") };
        specs.push(ServerSpec::of(b, &l.pool.server_socket, Addrs::named(addr.to_string(), vec![addr]), None, Introduction::default()));
    }
    let pool = Pool::with_limits(specs, Algo::RoundRobin);
    rt::spawn(run_checks(pool.clone(), checks.done()));
    pool
}

/// One tcp listener whose route health is `health` (a flow mapping), with one server at `addr`.
fn one(addr: SocketAddr, health: &str) -> String {
    format!(
        "tcp:\n  - listen: \":5432\"\n    health: {{every: 1h, timeout: 1s, rise: 1, fall: 1, {health}}}\n    to:\n      - addr: \"{addr}\"\n"
    )
}

#[test]
fn an_http2_check_passes_and_its_request_is_an_http2_request() {
    rt::block_on(async {
        let (addr, rx) = h2_server(|_| Answer { status: 200, body: b"ok".to_vec(), trailers: vec![] });
        let pool = pool_of(&one(addr, "path: /up, h2: true, expect: [{status: \"200\"}]"));
        let (fields, _body) = got(&rx).await;
        assert_eq!(header(&fields, ":method"), Some(&b"GET"[..]));
        assert_eq!(header(&fields, ":path"), Some(&b"/up"[..]));
        assert_eq!(header(&fields, ":scheme"), Some(&b"http"[..]));
        let s = pool.servers()[0].clone();
        rt::sleep(Duration::from_millis(100)).await;
        assert!(s.is_up(), "a 200 over HTTP/2 must pass");
    });
}

/// A server that restarts gracefully still answers what it has taken.
#[test]
fn an_http2_check_passes_on_a_server_that_is_leaving() {
    rt::block_on(async {
        let (addr, rx) = h2_server_that(true, |_| Answer { status: 200, body: b"ok".to_vec(), trailers: vec![] });
        let pool = pool_of(&one(addr, "path: /up, h2: true, expect: [{status: \"200\"}]"));
        let _ = got(&rx).await;
        rt::sleep(Duration::from_millis(100)).await;
        assert!(pool.servers()[0].is_up(), "GOAWAY with our stream in it is no failure");
    });
}

#[test]
fn an_http2_check_fails_when_the_status_is_wrong() {
    rt::block_on(async {
        let (addr, rx) = h2_server(|_| Answer { status: 503, body: vec![], trailers: vec![] });
        let pool = pool_of(&one(addr, "path: /up, h2: true, expect: [{status: \"200\"}]"));
        let _ = got(&rx).await;
        let s = pool.servers()[0].clone();
        settle(Duration::from_secs(5), || !s.is_up(), "a 503 over HTTP/2 must take the server down").await;
    });
}

#[test]
fn an_http2_reply_bigger_than_the_check_bound_fails() {
    rt::block_on(async {
        let (addr, rx) = h2_server(|_| Answer { status: 200, body: vec![b'x'; 40 * 1024], trailers: vec![] });
        let pool = pool_of(&one(addr, "path: /up, h2: true, expect: [{status: \"200\"}]"));
        let _ = got(&rx).await;
        let s = pool.servers()[0].clone();
        settle(Duration::from_secs(5), || !s.is_up(), "a body over the bound must fail the check").await;
    });
}

#[test]
fn grpc_health_passes_when_the_server_says_serving() {
    rt::block_on(async {
        // HealthCheckResponse{status: SERVING} in one gRPC message, then grpc-status 0.
        let (addr, rx) = h2_server(|_| Answer {
            status: 200,
            body: vec![0, 0, 0, 0, 2, 0x08, 0x01],
            trailers: vec![(b"grpc-status", b"0")],
        });
        let pool = pool_of(&one(addr, "type: grpc, service: \"\""));
        let (fields, _body) = got(&rx).await;
        assert_eq!(header(&fields, ":path"), Some(&b"/grpc.health.v1.Health/Check"[..]));
        assert_eq!(header(&fields, "content-type"), Some(&b"application/grpc"[..]));
        let s = pool.servers()[0].clone();
        rt::sleep(Duration::from_millis(100)).await;
        assert!(s.is_up(), "SERVING must pass the gRPC health check");
    });
}

#[test]
fn grpc_health_fails_when_the_server_is_not_serving() {
    rt::block_on(async {
        let (addr, rx) = h2_server(|_| Answer {
            status: 200,
            body: vec![0, 0, 0, 0, 2, 0x08, 0x02],
            trailers: vec![(b"grpc-status", b"0")],
        });
        let pool = pool_of(&one(addr, "type: grpc, service: \"\""));
        let _ = got(&rx).await;
        let s = pool.servers()[0].clone();
        settle(Duration::from_secs(5), || !s.is_up(), "NOT_SERVING must fail the gRPC health check").await;
    });
}

#[test]
fn grpc_health_sends_the_service_name_in_the_request() {
    rt::block_on(async {
        let (addr, rx) = h2_server(|_| Answer {
            status: 200,
            body: vec![0, 0, 0, 0, 2, 0x08, 0x01],
            trailers: vec![(b"grpc-status", b"0")],
        });
        let _pool = pool_of(&one(addr, "type: grpc, service: \"api.v1\""));
        let (_, body) = got(&rx).await;
        // One gRPC message: field 1 (service) as a length-delimited string.
        assert_eq!(body, [&[0u8, 0, 0, 0, 8, 0x0a, 6][..], b"api.v1"].concat());
    });
}

#[test]
fn an_http2_reply_with_oversized_trailers_fails() {
    rt::block_on(async {
        static BIG: &[u8] = &[b't'; 5 * 1024];
        let (addr, rx) = h2_server(|_| Answer {
            status: 200,
            body: vec![],
            trailers: vec![(b"x-t1", BIG), (b"x-t2", BIG), (b"x-t3", BIG), (b"x-t4", BIG)],
        });
        let pool = pool_of(&one(addr, "path: /up, h2: true, expect: [{status: \"200\"}]"));
        let _ = got(&rx).await;
        let s = pool.servers()[0].clone();
        settle(Duration::from_secs(5), || !s.is_up(), "oversized HTTP/2 trailers must fail the check").await;
    });
}
