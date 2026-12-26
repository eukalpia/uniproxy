//! What the cache is for: files that lie far away, on a server that is slow, or away for hours, with the disk near the
//! clients.

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

use crate::cache_slices::Place;
use crate::support::origin::{Origin, Step, answer, origin};
use crate::support::*;

fn letters(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 23) as u8).collect()
}

const LARGE: usize = 1_500_000;
const MEDIA: &str = ", stale: { if_error: 24h, while_revalidate: 1h, after: 300ms }, keep: 168h, coalesce: true";

/// A store with one picture for each path. It says 304 to who has it, and nothing at all while it is `away`.
fn far(fields: &'static str) -> (Origin, Rc<Cell<bool>>) {
    let away = Rc::new(Cell::new(false));
    let is_away = away.clone();
    let b = origin(move |head, _| {
        if is_away.get() {
            return vec![Step::Hang];
        }
        if head.contains("if-none-match: \"1\"") {
            return vec![Step::Wait(100), Step::Send(format!("HTTP/1.1 304 Not Modified\r\n{fields}etag: \"1\"\r\n\r\n").into_bytes())];
        }
        vec![Step::Wait(100), answer("200 OK", &format!("{fields}etag: \"1\"\r\n"), &letters(LARGE))]
    });
    (b, away)
}

/// The process begins again while the store is away, long after the picture was fresh.
#[test]
fn a_store_that_is_away_is_not_seen_even_after_a_restart() {
    let place = Place::new("far");
    rt::block_on(async {
        // (Strict about how long it is fresh, and not about what happens when it cannot be asked.)
        let (b, away) = far("cache-control: max-age=1, stale-while-revalidate=0\r\n");
        let (p, at) = (front(&place.start(b.addr, MEDIA), None), place.asker());
        client(move || assert!(at.get(p, "/a", "").body == letters(LARGE))).await;
        place.stored(1).await;
        rt::sleep(Duration::from_millis(1100)).await;
        // It is renewed, and the file is not written again.
        let at = place.asker();
        client(move || {
            let r = at.get(p, "/a", "");
            assert_eq!((r.header("x-cache").as_deref(), r.body.len()), (Some("REVALIDATED"), LARGE));
        })
        .await;
        assert_eq!((place.disk().stats().stored, b.asked()), (1, 2));
        away.set(true);
        rt::sleep(Duration::from_millis(1100)).await;
        let (p, at) = (front(&place.start(b.addr, MEDIA), None), place.asker());
        place.stored(1).await;
        client(move || {
            let began = Instant::now();
            let all: Vec<_> = (0..20)
                .map(|i| {
                    let at = at.clone();
                    std::thread::spawn(move || {
                        let (fields, status, len) = [("", 200, LARGE), ("Range: bytes=1000000-1000099\r\n", 206, 100), ("If-None-Match: \"1\"\r\n", 304, 0)][i % 3];
                        let r = at.get(p, "/a", fields);
                        assert_eq!((r.status, r.body.len(), r.header("x-cache").as_deref()), (status, len, Some("STALE")), "{}", r.head);
                    })
                })
                .collect();
            all.into_iter().for_each(|one| one.join().unwrap());
            assert!(began.elapsed() < Duration::from_millis(1500), "{:?}", began.elapsed());
        })
        .await;
        assert_eq!(b.asked(), 3, "one asks for all of them");
    });
}

/// There is nobody at the address: not even a connection.
#[test]
fn nobody_at_the_address() {
    let place = Place::new("nobody");
    rt::block_on(async {
        let (b, _) = far("cache-control: max-age=1\r\n");
        let (p, at) = (front(&place.start(b.addr, MEDIA), None), place.asker());
        client(move || at.get(p, "/a", "")).await;
        place.stored(1).await;
        // (The same cache in front of a port that nobody listens on.)
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (p, at) = (front(&place.start(free, ", stale: { if_error: 24h }"), None), place.asker());
        place.stored(1).await;
        rt::sleep(Duration::from_millis(1100)).await;
        client(move || {
            for _ in 0..3 {
                let r = at.get(p, "/a", "");
                assert_eq!((r.status, r.header("x-cache").as_deref(), r.body.len()), (200, Some("STALE"), LARGE));
            }
            assert_eq!(at.get(p, "/b", "").status, 503);
        })
        .await;
    });
}

/// More old answers at once than are renewed beside each other: everybody gets his, and in the end all are renewed.
#[test]
fn thousands_of_old_pictures_at_once() {
    rt::block_on(async {
        const MANY: usize = 1000;
        let b = origin(|head, _| vec![answer("200 OK", if head.contains("if-none-match") { "cache-control: max-age=600\r\n" } else { "cache-control: max-age=1\r\netag: \"1\"\r\n" }, b"x")]);
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    cache: {{ size: 16m, stale: {{ while_revalidate: 1h }} }}\n    http_after_response:\n      - \"set-header x-cache %[res.cache_status]\"\n", b.addr);
        let p = front(&service(&yaml, HttpOptions::default()), None);
        async fn round(p: SocketAddr) -> Vec<String> {
            client(move || {
                let mut h2 = h2c::Client::connect(p);
                h2.grant_everything();
                let mut told = Vec::new();
                for pages in (0..MANY).collect::<Vec<_>>().chunks(100) {
                    let ids: Vec<u32> = pages.iter().map(|n| h2.send("GET", "a.test", &format!("/{n}"), &[], None)).collect();
                    told.extend(ids.into_iter().map(|id| h2.read(id).header("x-cache").unwrap().to_owned()));
                }
                told
            })
            .await
        }
        assert!(round(p).await.iter().all(|s| s == "MISS"));
        rt::sleep(Duration::from_millis(1100)).await;
        assert!(round(p).await.iter().all(|s| s == "UPDATING"));
        rt::sleep(Duration::from_millis(300)).await;
        round(p).await;
        rt::sleep(Duration::from_millis(300)).await;
        let told = round(p).await;
        assert!(told.iter().all(|s| s == "HIT"), "{} are not renewed", told.iter().filter(|s| *s != "HIT").count());
    });
}
