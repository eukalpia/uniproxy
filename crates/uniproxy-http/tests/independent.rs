//! `timeouts.client_independent` and `server_independent` (HAProxy `option independent-streams`), for a
//! request whose body and answer are on their way at the same time.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use crate::support;

use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_rt as rt;

const STEP: Duration = Duration::from_millis(50);

/// A server that reads the head, does `then`, and answers at the end of the body, which has ten bytes.
fn server(then: impl Fn(&mut TcpStream) + Send + 'static) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let (mut got, mut byte) = (Vec::new(), [0; 1]);
            while !got.ends_with(b"\r\n\r\n") {
                if s.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                got.push(byte[0]);
            }
            then(&mut s);
        }
    });
    at
}

fn site(at: SocketAddr, timeouts: &str) -> SocketAddr {
    proxy(&format!("sites:\n  a.test:\n    to: [\"{at}\"]\n    health: off\n    timeouts: {{{timeouts}}}\n"), HttpOptions::default())
}

/// The client sends its body slowly, for longer than a server may be silent. That is no silence of the
/// server, which has nothing to say yet, unless it is said to be one.
#[test]
fn a_slow_upload_is_no_silence_of_the_server_unless_that_is_said() {
    rt::block_on(async {
        for (more, status) in [("", 200), (", server_independent: true", 504)] {
            let at = server(|s| {
                let mut body = [0; 10];
                if s.read_exact(&mut body).is_ok() {
                    let _ = s.write_all(&ok("all of it"));
                }
            });
            let p = site(at, &format!("request: 250ms, idle: 250ms, client: 5s{more}"));
            let got = client(move || {
                let mut c = connect(p);
                c.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\n").unwrap();
                for _ in 0..10 {
                    std::thread::sleep(STEP);
                    if c.write_all(b"x").is_err() {
                        break;
                    }
                }
                read_resp(&mut c, &mut Vec::new(), false).map(|r| r.status)
            })
            .await;
            assert_eq!(got, Some(status), "{more}");
        }
    });
}

/// The server answers at length while the client is silent in the middle of its body.
#[test]
fn a_long_answer_is_no_word_of_the_client_where_that_is_said() {
    rt::block_on(async {
        for (more, whole) in [("", true), (", client_independent: true", false)] {
            let at = server(|s| {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n");
                for _ in 0..10 {
                    std::thread::sleep(STEP);
                    let _ = s.write_all(b"y");
                }
                let _ = s.shutdown(Shutdown::Write);
                let _ = s.read_to_end(&mut Vec::new());
            });
            let p = site(at, &format!("request: 5s, idle: 5s, client: 250ms{more}"));
            let got = client(move || {
                let mut c = connect(p);
                c.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\nx").unwrap();
                let mut all = Vec::new();
                let _ = c.read_to_end(&mut all);
                String::from_utf8_lossy(&all).into_owned()
            })
            .await;
            assert_eq!(got.ends_with("yyyyyyyyyy"), whole, "{more}: {got}");
        }
    });
}
