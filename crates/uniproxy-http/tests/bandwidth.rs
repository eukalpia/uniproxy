//! Bandwidth limits on requests and responses: HTTP/1, HTTP/2, tunnels, the cache, and the rules
//! that set them.

use crate::support;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use support::h2c::Client;
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const MS: Duration = Duration::from_millis(1);
/// What the limits here let through in 390 ms.
const SIZE: usize = 200_000;
const SPEED: &str = "512000b/s";
/// Less than that by the first piece, and by what a delay may be caught up by.
const LIMITED: Duration = Duration::from_millis(280);
/// Long after it, and long before anything here times out.
const LATE: Duration = Duration::from_secs(4);

fn limited(took: Duration) -> bool {
    (LIMITED..LATE).contains(&took)
}

/// A site that sends `SIZE` bytes to everyone, with `rest` in its block.
fn site_with(limits: &str, rest: &str, answer: impl Fn(&Seen) -> Vec<u8> + 'static) -> SocketAddr {
    let server = backend(answer).addr;
    proxy(&format!("bandwidth:\n{limits}sites:\n  a.test:\n    to: [\"{server}\"]\n    health: off\n{rest}"), HttpOptions::default())
}

fn large(_: &Seen) -> Vec<u8> {
    ok(&"x".repeat(SIZE))
}

fn get(path: &str, fields: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").into_bytes()
}

/// How long a request of its own connection takes, with the response.
fn timed(p: SocketAddr, request: &[u8]) -> (Duration, Resp) {
    let began = Instant::now();
    let resp = one(p, request).expect("a response");
    (began.elapsed(), resp)
}

/// An upload that is cut must give back the window of what waits for its turn: the connection
/// lives on, and has only so much of it.
#[test]
fn uploads_that_are_cut_do_not_use_up_the_window_of_the_connection() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let slow = l.local_addr().unwrap();
    let (came, heads) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut b = [0; 4096];
            let _ = s.read(&mut b);
            came.send(()).unwrap();
            while s.read(&mut b).is_ok_and(|n| n > 0) {}
        }
    });
    rt::block_on(async move {
        let good = backend(|seen| ok(&seen.body.len().to_string()));
        let sites = format!("  slow.test:\n    to: [\"{slow}\"]\n    health: off\n    bandwidth: u\n{}", site("good.test", good.addr));
        let p = proxy(&format!("bandwidth: {{ u: {{ upload: 1000b/s }} }}\nsites:\n{sites}"), HttpOptions::default());
        client(move || {
            let mut c = Client::connect(p);
            for _ in 0..90 {
                let id = c.head("POST", "slow.test", "/", &[], false);
                c.data(id, &[b'x'; 16_000], false);
                heads.recv_timeout(LATE).unwrap();
                std::thread::sleep(4 * MS);
                c.reset(id);
            }
            let id = c.send("POST", "good.test", "/", &[], Some(&vec![b'y'; 900_000]));
            assert_eq!(c.read(id).body, b"900000");
        })
        .await;
    });
}

#[test]
fn a_download_takes_its_time_and_its_head_does_not() {
    rt::block_on(async {
        let p = site_with(&format!("  d: {{ download: {SPEED} }}\n"), "    bandwidth: d\n", large);
        let (head, all) = client(move || {
            let mut c = connect(p);
            let began = Instant::now();
            c.write_all(&get("/", "")).unwrap();
            let mut pending = vec![0; 15];
            c.read_exact(&mut pending).unwrap();
            let head = began.elapsed();
            let resp = read_resp(&mut c, &mut pending, false).unwrap();
            assert_eq!((resp.status, resp.body.len()), (200, SIZE));
            (head, began.elapsed())
        })
        .await;
        assert!(limited(all), "{all:?}");
        assert!(head < all / 2, "{head:?} of {all:?}");
    });
}

#[test]
fn a_response_in_chunks_and_a_compressed_one_are_limited_too() {
    rt::block_on(async {
        // Bytes that do not get smaller.
        let noise: Vec<u8> = (0..SIZE as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        let chunked = move |_: &Seen| {
            let mut out = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
            for piece in noise.chunks(50_000) {
                out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                out.extend_from_slice(piece);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            out
        };
        let p = site_with(&format!("  d: {{ download: {SPEED} }}\n"), "    bandwidth: d\n    compress: on\n", chunked);
        let (plain, coded) = client(move || (timed(p, &get("/", "")), timed(p, &get("/", "Accept-Encoding: gzip\r\n")))).await;
        assert!(limited(plain.0) && plain.1.body.len() == SIZE, "{:?}", plain.0);
        assert_eq!(coded.1.header("content-encoding").as_deref(), Some("gzip"));
        // It counts what the client gets.
        assert!(limited(coded.0 * u32::try_from(SIZE).unwrap() / u32::try_from(coded.1.body.len()).unwrap()), "{:?}", coded.0);
    });
}

#[test]
fn an_upload_takes_its_time_and_so_do_many_small_ones() {
    rt::block_on(async {
        let limits = format!("  u: {{ upload: {SPEED} }}\n  all: {{ upload: {SPEED}, per: src }}\n");
        let rules = "    http_request:\n      - \"set-bandwidth-limit u if { path /one }\"\n      - \"set-bandwidth-limit all if { path /many }\"\n";
        let p = site_with(&limits, rules, |seen| ok(&seen.body.len().to_string()));
        let (one_large, many_small) = client(move || {
            let post = |path: &str, n: usize| {
                let mut r = format!("POST {path} HTTP/1.1\r\nHost: a.test\r\nContent-Length: {n}\r\n\r\n").into_bytes();
                r.resize(r.len() + n, b'u');
                r
            };
            let large = timed(p, &post("/one", SIZE));
            assert_eq!(large.1.body, SIZE.to_string().into_bytes());
            let began = Instant::now();
            for _ in 0..20 {
                assert_eq!(one(p, &post("/many", SIZE / 20)).unwrap().status, 200);
            }
            (large.0, began.elapsed())
        })
        .await;
        assert!(limited(one_large), "{one_large:?}");
        assert!(limited(many_small), "{many_small:?}");
    });
}

#[test]
fn streams_of_http2_have_limits_of_their_own() {
    rt::block_on(async {
        let rules = "    http_request: [\"set-bandwidth-limit d if { path /slow }\"]\n";
        let p = site_with(&format!("  d: {{ download: {SPEED} }}\n"), rules, large);
        let (fast, slow) = client(move || {
            let mut c = Client::connect(p);
            c.grant_everything();
            let began = Instant::now();
            let slow = c.send("GET", "a.test", "/slow", &[], None);
            let fast = c.send("GET", "a.test", "/fast", &[], None);
            assert_eq!(c.read(fast).body.len(), SIZE);
            let first = began.elapsed();
            assert_eq!(c.read(slow).body.len(), SIZE);
            (first, began.elapsed())
        })
        .await;
        assert!(limited(slow), "{slow:?}");
        assert!(fast < slow, "{fast:?} {slow:?}");
    });
}

#[test]
fn clients_with_one_key_share_what_there_is() {
    rt::block_on(async {
        let limits = format!("  d: {{ download: {SPEED}, per: \"req.hdr(x-key)\" }}\n");
        let p = site_with(&limits, "    bandwidth: [d]\n", |_| ok(&"x".repeat(SIZE / 2)));
        let (together, other, nobody) = client(move || {
            let ask = |fields: &'static str| std::thread::spawn(move || timed(p, &get("/", fields)).0);
            let threads = [ask("X-Key: a\r\n"), ask("X-Key: a\r\n"), ask("X-Key: b\r\n"), ask("")];
            let [a, b, other, nobody] = threads.map(|t| t.join().unwrap());
            (a.max(b), other, nobody)
        })
        .await;
        assert!(limited(together), "{together:?}");
        assert!(other < together && nobody < together, "{other:?} {nobody:?} {together:?}");
    });
}

#[test]
fn the_rate_may_come_from_the_response() {
    rt::block_on(async {
        // As good as none, unless the application says how much.
        let rules = "    bandwidth: d\n    http_response: [\"set-bandwidth-limit d limit res.hdr(x-speed),add(0)\"]\n";
        let p = site_with("  d: { download: 100m/s }\n", rules, |seen| {
            let speed = if seen.head.contains("/slow") { "x-speed: 512000\r\n" } else { "" };
            format!("HTTP/1.1 200 OK\r\n{speed}content-length: {SIZE}\r\n\r\n{}", "x".repeat(SIZE)).into_bytes()
        });
        let (fast, slow) = client(move || (timed(p, &get("/", "")).0, timed(p, &get("/slow", "")).0)).await;
        assert!(limited(slow), "{slow:?}");
        assert!(fast < slow, "{fast:?} {slow:?}");
    });
}

#[test]
fn the_cache_is_not_a_way_around() {
    rt::block_on(async {
        let answer = |_: &Seen| format!("HTTP/1.1 200 OK\r\ncache-control: max-age=60\r\ncontent-length: {SIZE}\r\n\r\n{}", "x".repeat(SIZE)).into_bytes();
        let rest = "    cache: { size: 10m, max_object: 1m }\n    bandwidth: d\n";
        let p = site_with(&format!("  d: {{ download: {SPEED} }}\n"), rest, answer);
        let (h1, h2) = client(move || {
            timed(p, &get("/", ""));
            let (took, hit) = timed(p, &get("/", ""));
            assert!(hit.header("age").is_some(), "{}", hit.head);
            let mut c = Client::connect(p);
            c.grant_everything();
            let began = Instant::now();
            let id = c.send("GET", "a.test", "/", &[], None);
            let resp = c.read(id);
            assert_eq!((resp.body.len(), resp.header("age").is_some()), (SIZE, true));
            (took, began.elapsed())
        })
        .await;
        assert!(limited(h1) && limited(h2), "{h1:?} {h2:?}");
    });
}

/// A server that answers as it reads: every byte of the request comes back at once.
fn echo() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let (mut got, mut buf) = (Vec::new(), [0; 65536]);
        let body = loop {
            let n = s.read(&mut buf).unwrap();
            got.extend_from_slice(&buf[..n]);
            if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {ECHOED}\r\n\r\n").as_bytes()).unwrap();
        s.write_all(&got[body..]).unwrap();
        while let Ok(n @ 1..) = s.read(&mut buf) {
            let _ = s.write_all(&buf[..n]);
        }
    });
    addr
}

const ECHOED: usize = 40_000;

#[test]
fn waiting_for_the_turn_is_not_silence() {
    // A piece every 400 ms, and who is silent for 250 ms is given up. While one direction waits
    // for its turn, the other has nothing to pass on.
    for limit in ["{ download: 40000b/s, min_size: 16000b }", "{ upload: 40000b/s, min_size: 16000b }"] {
        rt::block_on(async {
            let site = format!("  a.test:\n    to: [\"{}\"]\n    health: off\n    bandwidth: x\n    timeouts: {{ idle: 250ms }}\n", echo());
            let p = proxy(&format!("bandwidth: {{ x: {limit} }}\nsites:\n{site}"), HttpOptions::default());
            let (took, resp) = client(move || {
                let mut post = format!("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: {ECHOED}\r\n\r\n").into_bytes();
                post.resize(post.len() + ECHOED, b'u');
                timed(p, &post)
            })
            .await;
            assert_eq!((resp.status, resp.body.len()), (200, ECHOED), "{limit}");
            assert!(took > 500 * MS, "{limit}: {took:?}");
        });
    }
}
