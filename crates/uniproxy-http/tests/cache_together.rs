//! `cache.coalesce`: one request to the server for all who want the same, and that this one harms nobody.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::support::origin::{Step, answer, origin};
use crate::support::*;

fn site(b: SocketAddr, cache: &str, more: &str) -> String {
    format!("sites:\n  a.test:\n    routes:\n      - to: [\"{b}\"]\n        retries: 0\n        timeouts: {{ connect: 1s, request: 4s, idle: 4s }}\n    cache: {{ size: 64m, max_object: 8m, coalesce: true{cache} }}\n    http_after_response:\n      - \"set-header x-cache %[res.cache_status]\"\n{more}")
}

fn get(p: SocketAddr, path: &str, fields: &str) -> Resp {
    one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").as_bytes()).unwrap_or_else(|| panic!("no answer for {path}"))
}

fn letters(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 23) as u8).collect()
}

/// `n` clients at once, each on a thread of its own, and what each got.
fn crowd<T: Send + 'static>(n: usize, each: impl Fn(usize) -> T + Send + Sync + 'static) -> Vec<T> {
    let each = Arc::new(each);
    let all: Vec<_> = (0..n).map(|i| (each.clone(), i)).map(|(each, i)| std::thread::spawn(move || each(i))).collect();
    all.into_iter().map(|one| one.join().unwrap()).collect()
}

const FOR_ALL: &str = "cache-control: max-age=60\r\n";

/// Two threads of the proxy: the first server connection is all that the server sees.
#[test]
fn hundreds_of_clients_for_a_cold_key_are_one_request() {
    rt::block_on(async {
        let body = letters(300_000);
        let (first, rest) = (body[..100_000].to_vec(), body[100_000..].to_vec());
        let b = origin(move |_, _| {
            let head = format!("HTTP/1.1 200 OK\r\n{FOR_ALL}content-length: 300000\r\n\r\n");
            vec![Step::Wait(300), Step::Send([head.as_bytes(), &first].concat()), Step::Wait(300), Step::Send(rest.clone())]
        });
        let svc = service(&site(b.addr, "", ""), HttpOptions { threads: 2, ..HttpOptions::default() });
        let ports = [front_of(&svc, 0), front_of(&svc, 1)];
        let statuses = client(move || {
            crowd(300, move |i| {
                // Some come when it is on its way already.
                std::thread::sleep(Duration::from_millis([0, 150, 450][i % 3]));
                let r = get(ports[i % 2], "/big", "");
                assert!(r.status == 200 && r.body == body, "{i}: {} bytes", r.body.len());
                r.header("x-cache").unwrap()
            })
        })
        .await;
        assert_eq!(b.asked(), 1);
        assert_eq!(statuses.iter().filter(|s| *s == "MISS").count(), 1);
        assert!(statuses.iter().all(|s| s == "MISS" || s == "HIT"), "{statuses:?}");
        // Both threads have it now.
        client(move || assert!(ports.iter().all(|p| get(*p, "/big", "").header("x-cache").as_deref() == Some("HIT")))).await;
        assert_eq!(b.asked(), 1);
    });
}

/// The answer turns out to be for one client. The others do not wait for one another, and not a second time.
#[test]
fn what_is_not_for_all_is_fetched_by_everybody_at_once() {
    rt::block_on(async {
        for fields in ["cache-control: private\r\n", "cache-control: max-age=60\r\nset-cookie: sid=1\r\n", ""] {
            let b = origin(move |head, _| vec![Step::Wait(300), answer("200 OK", fields, head.split("x-me: ").nth(1).unwrap().split('\r').next().unwrap().as_bytes())]);
            let p = proxy(&site(b.addr, "", ""), HttpOptions::default());
            client(move || {
                let began = Instant::now();
                let took = crowd(100, move |i| {
                    let r = get(p, "/mine", &format!("x-me: client {i}\r\n"));
                    assert_eq!((r.status, String::from_utf8(r.body).unwrap()), (200, format!("client {i}")));
                });
                assert!(took.len() == 100 && began.elapsed() < Duration::from_millis(1500), "one after the other: {:?}", began.elapsed());
                // For a while nobody waits at all.
                let began = Instant::now();
                crowd(30, move |i| get(p, "/mine", &format!("x-me: {i}\r\n")));
                assert!(began.elapsed() < Duration::from_millis(590), "{:?}", began.elapsed());
            })
            .await;
            assert_eq!(b.asked(), 130);
        }
    });
}

/// The first client reads nothing. The others have the whole answer long before it, and the next ones from the cache.
#[test]
fn a_slow_client_holds_nobody_up() {
    rt::block_on(async {
        let body = letters(6_000_000);
        let of_server = body.clone();
        let b = origin(move |_, _| vec![Step::Wait(100), answer("200 OK", FOR_ALL, &of_server)]);
        let p = proxy(&site(b.addr, "", ""), HttpOptions::default());
        client(move || {
            let mut slow = connect(p);
            slow.write_all(b"GET /film HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(50));
            let began = Instant::now();
            let whole = body.clone();
            crowd(5, move |_| assert!(get(p, "/film", "").body == whole));
            assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
            assert_eq!(get(p, "/film", "").header("x-cache").as_deref(), Some("HIT"));
            // He gets all of it as well.
            let r = read_resp(&mut slow, &mut Vec::new(), false).unwrap();
            assert!(r.body == body);
        })
        .await;
        assert_eq!(b.asked(), 1);
    });
}

/// The first client leaves: before the head has come, or in the middle of the body.
#[test]
fn a_client_that_leaves_takes_nothing_along() {
    rt::block_on(async {
        for before_the_head in [true, false] {
            let body = letters(1_000_000);
            let halves = body.clone();
            let b = origin(move |_, _| {
                let head = format!("HTTP/1.1 200 OK\r\n{FOR_ALL}content-length: 1000000\r\n\r\n");
                vec![Step::Wait(400), Step::Send([head.as_bytes(), &halves[..500_000]].concat()), Step::Wait(400), Step::Send(halves[500_000..].to_vec())]
            });
            let p = proxy(&site(b.addr, "", ""), HttpOptions::default());
            client(move || {
                let mut first = connect(p);
                first.write_all(b"GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
                std::thread::sleep(Duration::from_millis(100));
                let whole = body.clone();
                let others = std::thread::spawn(move || crowd(20, move |_| assert!(get(p, "/a", "").body == whole)));
                std::thread::sleep(Duration::from_millis(100));
                if !before_the_head {
                    first.read_exact(&mut [0; 1000]).unwrap();
                }
                drop(first);
                others.join().unwrap();
                assert_eq!(get(p, "/a", "").header("x-cache").as_deref(), Some("HIT"));
            })
            .await;
            assert_eq!((b.asked(), b.left.get()), (1, 0), "{before_the_head}");
        }
    });
}

/// Nobody waits any more: the fetch goes on for a moment, and what has come is stored.
#[test]
fn an_answer_that_nobody_waits_for_is_stored() {
    rt::block_on(async {
        let b = origin(|_, _| vec![Step::Wait(300), answer("200 OK", FOR_ALL, b"for the next one")]);
        let p = proxy(&site(b.addr, "", ""), HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(100));
            drop(s);
            std::thread::sleep(Duration::from_millis(500));
            let r = get(p, "/a", "");
            assert_eq!((r.body.as_slice(), r.header("x-cache").as_deref()), (&b"for the next one"[..], Some("HIT")));
        })
        .await;
        assert_eq!(b.asked(), 1);
    });
}

/// The server gives nothing. Those who have waited hear that with the first one, and nobody waits longer than he has to.
#[test]
fn a_failure_is_for_all_who_have_waited() {
    rt::block_on(async {
        let b = origin(|head, _| if head.starts_with("GET /dead") { vec![Step::Wait(300), Step::Close] } else { vec![Step::Hang] });
        let p = proxy(&site(b.addr, "", ""), HttpOptions::default());
        client(move || assert_eq!(crowd(50, move |_| get(p, "/dead", "").status), [502; 50])).await;
        // (One is sent again on a new connection, when the server has closed the one before without an answer.)
        assert!(b.asked() <= 2, "{}", b.asked());
        let p = proxy(&site(b.addr, "", "").replace("coalesce: true", "coalesce: { wait: 500ms }"), HttpOptions::default());
        let before = b.asked();
        client(move || {
            let mut first = connect(p);
            first.write_all(b"GET /hangs HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let mut second = connect(p);
            second.write_all(b"GET /hangs HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(1000));
            let began = Instant::now();
            assert_eq!(read_resp(&mut second, &mut Vec::new(), false).unwrap().status, 504);
            assert!(began.elapsed() < Duration::from_millis(4500));
        })
        .await;
        assert_eq!(b.asked() - before, 2, "after half a second he asks the server himself");
        b.released.set(true);
    });
}

/// An answer without a length, and one that is too large for the cache, which nobody knows before.
#[test]
fn a_length_that_nobody_knows() {
    rt::block_on(async {
        let small = letters(100_000);
        let large = letters(12_000_000);
        let (s, l) = (small.clone(), large.clone());
        let b = origin(move |head, _| {
            let body = if head.starts_with("GET /small") { &s } else { &l };
            let mut steps = vec![Step::Wait(200), Step::Send(format!("HTTP/1.1 200 OK\r\n{FOR_ALL}transfer-encoding: chunked\r\n\r\n").into_bytes())];
            for piece in body.chunks(1_000_000) {
                steps.push(Step::Send([format!("{:x}\r\n", piece.len()).as_bytes(), piece, b"\r\n"].concat()));
            }
            steps.push(Step::Send(b"0\r\n\r\n".to_vec()));
            steps
        });
        let p = proxy(&site(b.addr, "", ""), HttpOptions::default());
        client(move || {
            for (path, body) in [("/small", small), ("/large", large)] {
                let wanted = body.clone();
                crowd(8, move |i| {
                    let r = get(p, path, "");
                    assert!(r.body == wanted, "{path} {i}: {} bytes, {}", r.body.len(), r.head);
                });
                // HTTP/1.0 knows no chunks.
                let r = one(p, format!("GET {path} HTTP/1.0\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
                assert!(r.body == body && r.header("transfer-encoding").is_none());
            }
            assert_eq!(get(p, "/small", "").header("x-cache").as_deref(), Some("HIT"));
            assert_eq!(get(p, "/large", "").header("x-cache").as_deref(), Some("MISS"));
        })
        .await;
        assert_eq!((b.asked_for("/small"), b.asked_for("/large")), (2, 3));
    });
}

/// One alone may take his time, also with an answer that has no place in the cache.
#[test]
fn a_slow_client_alone_is_not_cut_off() {
    rt::block_on(async {
        let large = letters(12_000_000);
        let of_server = large.clone();
        let b = origin(move |_, _| {
            let mut steps = vec![Step::Send(format!("HTTP/1.1 200 OK\r\n{FOR_ALL}transfer-encoding: chunked\r\n\r\n").into_bytes())];
            steps.extend(of_server.chunks(500_000).map(|piece| Step::Send([format!("{:x}\r\n", piece.len()).as_bytes(), piece, b"\r\n"].concat())));
            steps.push(Step::Send(b"0\r\n\r\n".to_vec()));
            steps
        });
        let yaml = site(b.addr, "", "").replace("idle: 4s", "idle: 20s");
        let p = proxy(&yaml, HttpOptions::default());
        client(move || {
            let mut s = connect(p);
            s.write_all(b"GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            std::thread::sleep(Duration::from_millis(11_000));
            let r = read_resp(&mut s, &mut Vec::new(), false).unwrap();
            assert!(r.body == large, "{} bytes", r.body.len());
        })
        .await;
    });
}

/// An old answer becomes one that is too large for the cache: nobody fetches all of that for nobody.
#[test]
fn what_nobody_reads_and_nobody_keeps_is_given_up() {
    rt::block_on(async {
        let b = origin(|_, n| match n {
            0 => vec![answer("200 OK", "cache-control: max-age=1\r\n", b"small")],
            _ => {
                let mut steps = vec![Step::Send(format!("HTTP/1.1 200 OK\r\n{FOR_ALL}transfer-encoding: chunked\r\n\r\n").into_bytes())];
                steps.extend((0..200).map(|_| Step::Send([&b"f4240\r\n"[..], &letters(1_000_000), b"\r\n"].concat())));
                steps
            }
        });
        let p = proxy(&site(b.addr, ", stale: { while_revalidate: 1h }", ""), HttpOptions::default());
        client(move || get(p, "/a", "")).await;
        rt::sleep(Duration::from_millis(1100)).await;
        client(move || assert_eq!(get(p, "/a", "").header("x-cache").as_deref(), Some("UPDATING"))).await;
        let began = Instant::now();
        while b.left.get() == 0 {
            assert!(began.elapsed() < Duration::from_secs(5), "it goes on for ever");
            rt::sleep(Duration::from_millis(5)).await;
        }
    });
}

#[test]
fn conditions_and_codings_of_many_at_once() {
    rt::block_on(async {
        let text = "a line of text\n".repeat(500);
        let of_server = text.clone();
        let b = origin(move |_, _| vec![Step::Wait(300), answer("200 OK", &format!("{FOR_ALL}etag: \"1\"\r\ncontent-type: text/plain\r\n"), of_server.as_bytes())]);
        let p = proxy(&site(b.addr, "", "    compress: on\n"), HttpOptions::default());
        client(move || {
            crowd(60, move |i| {
                let coding = if i % 2 == 0 { "Accept-Encoding: gzip\r\n" } else { "" };
                match i % 3 {
                    0 => {
                        let r = get(p, "/a", &format!("{coding}If-None-Match: \"1\"\r\n"));
                        assert_eq!((r.status, r.body.len()), (304, 0), "{i}");
                    }
                    _ => {
                        let r = get(p, "/a", &format!("{coding}If-None-Match: \"0\"\r\n"));
                        assert_eq!((r.status, r.header("content-encoding").as_deref()), (200, (i % 2 == 0).then_some("gzip")), "{i}");
                        let mut plain = String::new();
                        match i % 2 {
                            0 => _ = flate2::read::GzDecoder::new(&r.body[..]).read_to_string(&mut plain).unwrap(),
                            _ => plain = String::from_utf8(r.body).unwrap(),
                        }
                        assert!(plain == text, "{i}");
                    }
                }
            })
        })
        .await;
        assert_eq!(b.asked(), 2, "one for each coding");
        assert!(b.seen.borrow().iter().all(|head| !head.to_ascii_lowercase().contains("if-none-match")));
    });
}

/// Clients of HTTP/2 share a connection: a stream that is reset takes nothing along either.
#[test]
fn streams_of_one_connection_wait_together() {
    rt::block_on(async {
        let body = letters(400_000);
        let of_server = body.clone();
        let b = origin(move |_, _| vec![Step::Wait(300), answer("200 OK", FOR_ALL, &of_server)]);
        let p = proxy(&site(b.addr, "", ""), HttpOptions::default());
        client(move || {
            let mut h2 = h2c::Client::connect(p);
            h2.grant_everything();
            let ids: Vec<u32> = (0..50).map(|_| h2.send("GET", "a.test", "/a", &[], None)).collect();
            std::thread::sleep(Duration::from_millis(100));
            h2.reset(ids[0]);
            for id in &ids[1..] {
                let r = h2.read(*id);
                assert!(r.status == 200 && r.body == body, "{id}: {:?}", r.headers);
            }
        })
        .await;
        assert_eq!(b.asked(), 1);
    });
}

/// The same over QUIC. A client that gives up takes nothing along.
#[test]
fn clients_of_http3_wait_like_the_others() {
    rt::block_on(async {
        let body = letters(400_000);
        let of_server = body.clone();
        let b = origin(move |_, _| vec![Step::Wait(300), answer("200 OK", "cache-control: max-age=1\r\n", &of_server)]);
        let yaml = site(b.addr, ", stale: { while_revalidate: 1h }", "");
        let p = front3::front3(&service(&yaml, HttpOptions::default()), &["a.test"], None, uniproxy_quic::Settings::default());
        let h3 = h3c::Client::connect(p, "a.test").await;
        let ids: Vec<_> = (0..20).map(|_| h3.send("GET", "a.test", "/a", &[], None)).collect();
        for id in ids {
            let r = h3.read(id).await;
            assert!(r.status == 200 && r.body == body, "{:?}", r.headers);
        }
        assert_eq!(b.asked(), 1);
        rt::sleep(Duration::from_millis(1100)).await;
        let r = h3.read(h3.send("GET", "a.test", "/a", &[], None)).await;
        assert_eq!((r.header("x-cache"), r.body.len()), (Some("UPDATING"), 400_000), "{:?}", r.headers);
    });
}

/// The rules on answers run once for all, and those on what goes out for each.
#[test]
fn rules_run_where_they_belong() {
    rt::block_on(async {
        let b = origin(|_, _| vec![Step::Wait(200), answer("200 OK", FOR_ALL, b"x")]);
        let rules = "      - \"set-header x-me %[req.hdr(x-me)]\"\n    http_response:\n      - \"set-header x-first %[req.hdr(x-me)]\"\n";
        let p = proxy(&site(b.addr, "", rules), HttpOptions::default());
        let firsts = client(move || {
            crowd(20, move |i| {
                let r = get(p, "/a", &format!("x-me: {i}\r\n"));
                assert_eq!(r.header("x-me"), Some(i.to_string()));
                r.header("x-first").unwrap()
            })
        })
        .await;
        assert!(firsts.iter().all(|first| *first == firsts[0]), "{firsts:?}");
        assert_eq!(b.asked(), 1);
    });
}

/// Each asks for something else: nobody waits, whatever there is of that.
#[test]
fn many_different_requests_do_not_wait_for_one_another() {
    rt::block_on(async {
        let b = origin(|_, _| vec![Step::Wait(200), answer("200 OK", FOR_ALL, b"x")]);
        let p = proxy(&site(b.addr, "", ""), HttpOptions::default());
        static DONE: AtomicUsize = AtomicUsize::new(0);
        client(move || {
            let began = Instant::now();
            // (More at once than the system lets wait at the door of the server would fail there.)
            crowd(100, move |i| {
                assert_eq!(get(p, &format!("/{i}"), "").status, 200);
                DONE.fetch_add(1, SeqCst);
            });
            assert!(began.elapsed() < Duration::from_millis(1500), "{:?}", began.elapsed());
        })
        .await;
        assert_eq!((DONE.load(SeqCst), b.asked()), (100, 100));
    });
}
