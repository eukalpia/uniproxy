//! Requests of HTTP/3 that the client gives up: many at once end the connection, however they are given up, and
//! what an honest client does never does that.

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_h3::{Connection, ErrorCode, Output, Settings as Http};
use uniproxy_http::HttpOptions;
use uniproxy_quic::{Lost, Settings};
use uniproxy_rt as rt;

use crate::support::front3::front3;
use crate::support::h3c::{Client, until};
use crate::support::{Backend, backend, ok, service, site};

fn front(b: &Backend) -> SocketAddr {
    let yaml = format!("sites:\n{}", site("a.test", b.addr));
    front3(&service(&yaml, HttpOptions::default()), &["a.test"], None, Settings::default())
}

/// The bytes of a GET, as a client sends them on the stream.
fn get() -> Vec<u8> {
    let mut c = Connection::client(Http::client());
    let fields: [(&[u8], &[u8]); 4] = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"a.test"), (b":path", b"/")];
    let id = c.open(&fields, true).unwrap();
    let sent = std::iter::from_fn(|| c.poll_output()).filter_map(|o| match o {
        Output::Data { stream, data, .. } if stream == id => Some(data),
        _ => None,
    });
    sent.flatten().collect()
}

/// Goes on with `give_up` until the server has had enough of it.
async fn until_closed(c: &Client, mut give_up: impl FnMut(&Client)) -> Lost {
    for _ in 0..100 {
        if !c.is_open() {
            break;
        }
        for _ in 0..20 {
            give_up(c);
        }
        rt::sleep(Duration::from_millis(1)).await;
    }
    assert!(!c.is_open(), "two thousand in a moment, and nobody minds");
    c.lost().await
}

const ENOUGH: Lost = Lost::Closed(ErrorCode::H3_EXCESSIVE_LOAD.0);

#[test]
fn requests_that_are_given_up_as_they_are_sent_are_counted() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let c = Client::connect(front(&b), "a.test").await;
        // The word that the answer is not wanted is in the packet of the request, and even before it.
        let why = until_closed(&c, |c| c.cancel(c.send("GET", "a.test", "/", &[], None))).await;
        assert_eq!(why, ENOUGH);
        let seen = b.seen.borrow().len();
        assert!(seen <= 100, "{seen} requests went to the server");
    });
}

#[test]
fn streams_that_are_opened_only_to_be_given_up_are_counted() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        for how in [Client::give_up, Client::stop] {
            let c = Client::connect(front(&b), "a.test").await;
            let why = until_closed(&c, |c| {
                if let Some(id) = c.open_bare() {
                    how(c, id);
                }
            })
            .await;
            assert_eq!(why, ENOUGH);
        }
        assert_eq!(b.seen.borrow().len(), 0);
    });
}

#[test]
fn a_request_that_comes_after_it_was_given_up_is_not_served() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let c = Client::connect(front(&b), "a.test").await;
        let id = c.open_bare().unwrap();
        c.stop(id);
        rt::sleep(Duration::from_millis(50)).await;
        c.write_bare(id, &get());
        rt::sleep(Duration::from_millis(100)).await;
        assert_eq!(b.seen.borrow().len(), 0);
        // The next one is.
        let id = c.open_bare().unwrap();
        c.write_bare(id, &get());
        until("the request", || b.seen.borrow().len() == 1).await;
        assert!(c.is_open());
    });
}

/// A CDN has thousands of requests on one connection, and a browser that scrolls gives up a screen full of pictures
/// at a time.
#[test]
fn honest_clients_are_not_stopped() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let c = Client::connect(front(&b), "a.test").await;
        let ask = |many: usize| (0..many).map(|_| c.send("GET", "a.test", "/", &[], None)).collect::<Vec<_>>();
        for round in 0..30 {
            for id in ask(100) {
                assert_eq!(c.read(id).await.status, 200, "{round}");
            }
        }
        let pictures = ask(100);
        let (gone, seen) = pictures.split_at(90);
        gone.iter().for_each(|id| c.cancel(*id));
        for id in seen {
            assert_eq!(c.read(*id).await.status, 200);
        }
        for id in ask(50) {
            assert_eq!(c.read(id).await.status, 200);
        }
        assert!(c.is_open());
    });
}

/// The trailers are the end of a request. A client that leaves its streams open after them has places for new ones
/// all the same.
#[test]
fn streams_that_stay_open_after_the_trailers_do_not_add_up() {
    rt::block_on(async {
        let b = backend(|_| ok("hi"));
        let c = Client::connect(front(&b), "a.test").await;
        for n in 0..250 {
            let id = c.head("POST", "a.test", "/", &[], false);
            c.trailers_without_end(id);
            assert_eq!(c.read(id).await.status, 200, "{n}");
            until("the word that nobody waits for the end", || c.answer(id).stopped == Some(ErrorCode::H3_NO_ERROR)).await;
        }
        assert!(c.is_open());
    });
}
