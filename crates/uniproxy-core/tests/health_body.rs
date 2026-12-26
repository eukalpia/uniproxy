//! What the rules of an HTTP check see of a reply: its content, however the server has sent it.

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_config::model::{ExpectOpts, HealthCheck, HttpRule, HttpTest};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_rt::{self as rt, TcpListener};

use crate::support::check_all;

/// Answers each request with `pieces`, one after the other, and closes unless it `stays`. Counts the
/// connections that have come to their end.
fn answers(pieces: Vec<Vec<u8>>, stays: bool) -> (SocketAddr, Rc<Cell<u32>>) {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let (addr, over) = (l.local_addr().unwrap(), Rc::new(Cell::new(0)));
    let count = over.clone();
    let pieces = Rc::new(pieces);
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (pieces, count) = (pieces.clone(), count.clone());
            rt::spawn(async move {
                let _ = s.recv(rt::buf_pool().get()).await;
                for piece in pieces.iter() {
                    let _ = s.send_all(Buf::from_vec(piece.clone())).await;
                    rt::sleep(Duration::from_millis(2)).await;
                }
                if stays {
                    let _ = s.recv(rt::buf_pool().get()).await; // until the check has seen enough
                }
                count.set(count.get() + 1);
            });
        }
    });
    (addr, over)
}

fn string(s: &str) -> HttpTest {
    HttpTest::String(s.as_bytes().to_vec())
}

/// Whether a check with these rules (`true`: it must not hold) passes when `pieces` is the answer.
fn passes(pieces: &[&str], stays: bool, rules: &[(bool, HttpTest)]) -> bool {
    rt::block_on(async {
        let (addr, over) = answers(pieces.iter().map(|p| p.as_bytes().to_vec()).collect(), stays);
        let expect = rules.iter().map(|(negate, test)| HttpRule { negate: *negate, test: test.clone(), comment: None, opts: ExpectOpts::default() });
        let check = HealthCheck {
            expect: expect.collect(),
            every: Duration::from_millis(5),
            timeout: Duration::from_millis(500),
            fall: 1,
            ..HealthCheck::default()
        };
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, CheckParams::compile(&check, &uniproxy_acl::cond::AclSet::new()).unwrap()));
        while over.get() < 2 {
            rt::sleep(Duration::from_millis(1)).await;
        }
        pool.servers()[0].is_up()
    })
}

const CHUNKED: &str = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nTransfer-Encoding: Chunked\r\n\r\n";

#[test]
fn chunks_are_put_together_before_a_rule_looks() {
    let ok = [(false, HttpTest::RString("^ok$".into()))];
    let whole = format!("{CHUNKED}2\r\nok\r\n0\r\n\r\n");
    assert!(passes(&[&whole], false, &ok));
    // The end of the body is enough, without the end of the connection.
    assert!(passes(&[&whole], true, &ok));
    // In pieces, wherever they are cut, and with an extension and a trailer.
    assert!(passes(&[CHUNKED, "1;a=b\r", "\no", "\r\n", "1\r\nk\r\n0", "\r\nx: y\r\n", "\r\n"], true, &ok));
    assert!(!passes(&[&format!("{CHUNKED}3\r\nnok\r\n0\r\n\r\n")], false, &ok));
}

#[test]
fn a_text_that_two_chunks_share_is_found() {
    let shared = format!("{CHUNKED}4\r\nmain\r\n7\r\ntenance\r\n0\r\n\r\n");
    assert!(passes(&[&shared], false, &[(false, string("maintenance"))]));
    assert!(!passes(&[&shared], false, &[(true, string("maintenance"))]), "a rule that it is not there");
}

#[test]
fn the_sizes_of_the_chunks_are_no_part_of_the_body() {
    let reply = format!("{CHUNKED}5\r\nhello\r\n0\r\n\r\n");
    assert!(passes(&[&reply], false, &[(true, string("5")), (true, string("0")), (false, string("hello"))]));
}

#[test]
fn chunks_that_are_none_fail_the_check() {
    for bad in ["zz\r\nok\r\n0\r\n\r\n", "2\r\nokay\r\n0\r\n\r\n", "ffffffffffffffffff\r\nok"] {
        assert!(!passes(&[&format!("{CHUNKED}{bad}")], false, &[(true, string("nothing of the kind"))]), "{bad:?}");
    }
}

/// A long body is looked at as far as a check reads one, and no further.
#[test]
fn a_body_in_many_small_chunks_is_read_up_to_the_limit() {
    let many = |n: usize, last: &str| format!("{CHUNKED}{}{:x}\r\n{last}\r\n0\r\n\r\n", "1\r\n.\r\n".repeat(n), last.len());
    assert!(passes(&[&many(16_000, "end")], true, &[(false, string("end"))]));
    assert!(!passes(&[&many(16_384, "end")], true, &[(false, string("end"))]));
}

/// `103 Early Hints` and the like come before the reply.
#[test]
fn what_comes_before_the_reply_is_not_the_reply() {
    let hints = "HTTP/1.1 103 Early Hints\r\nlink: </a.css>; rel=preload\r\n\r\n";
    let reply = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    assert!(passes(&[&format!("{hints}{reply}")], false, &[]));
    assert!(passes(&[hints, "HTTP/1.1 100 Continue\r\n\r\n", reply], false, &[(false, HttpTest::Status(vec![(200, 200)])), (false, string("ok"))]));
    assert!(!passes(&[hints, "HTTP/1.1 503 No\r\ncontent-length: 0\r\n\r\n"], false, &[]));
    assert!(!passes(&[hints], false, &[]), "nothing comes after it");
    // After this one another protocol begins: it is the last word of HTTP.
    assert!(passes(&["HTTP/1.1 101 Switching Protocols\r\nupgrade: x\r\n\r\n"], false, &[(false, HttpTest::Status(vec![(101, 101)]))]));
}

/// A server that sends nothing but such replies does not keep a check busy beyond its time.
#[test]
fn a_server_that_never_comes_to_the_reply_fails_the_check() {
    let hints = "HTTP/1.1 103 Early Hints\r\n\r\n".repeat(600);
    assert!(!passes(&[&hints, &hints, &hints], true, &[]));
}
