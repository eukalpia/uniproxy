//! `show quic` with a client of HTTP/3 whose request is open, and once that client has gone.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use uniproxy_http::HttpOptions;
use uniproxy_quic::Settings;
use uniproxy_rt as rt;

use crate::api_more::api;
use crate::support::front3::front3;
use crate::support::h3c::Client;
use crate::support::{admin_of, client, service, site};

/// A server that answers its one request once `answer` is told to.
fn held_server(answer: mpsc::Receiver<()>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).is_ok_and(|n| n > 0) {
            head.push(b[0]);
        }
        answer.recv().unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\ndone").unwrap();
    });
    addr
}

#[test]
fn an_open_request_is_shown_and_a_connection_that_has_gone_is_not() {
    let (answer, wait) = mpsc::channel::<()>();
    let server = held_server(wait);
    rt::block_on(async {
        let svc = service(&format!("sites:\n{}", site("a.test", server)), HttpOptions::default());
        let admin = admin_of(&svc, Some("token"));
        let c = Client::connect(front3(&svc, &["a.test"], None, Settings::default()), "a.test").await;
        let id = c.send("GET", "a.test", "/", &[], None);
        let conn = client(move || {
            let since = Instant::now();
            let stream = loop {
                let shown = api(admin, "show quic stream", Some("token"));
                if shown.contains(".0000: age=") {
                    break shown;
                }
                // Under a loaded machine a request can take seconds to show: the listing is
                // printed on failure, so that the cause can be read from it.
                assert!(since.elapsed() < Duration::from_secs(20), "no request in the list: {shown}\nall: {}", api(admin, "show quic all", Some("token")));
                std::thread::sleep(Duration::from_millis(5));
            };
            let conn = stream.split('.').next().unwrap().to_string();
            assert!(!conn.is_empty() && conn.starts_with("0x"), "{stream}");

            let oneline = api(admin, "show quic", Some("token"));
            let row = oneline.lines().find(|l| l.starts_with(&format!("{conn}/"))).unwrap_or_else(|| panic!("{oneline}"));
            assert!(row.contains(" ESTAB ") && row.contains(" 127.0.0.1:"), "{row}");

            let full = api(admin, &format!("show quic {conn}"), Some("token"));
            assert!(full.starts_with(&format!("* {conn}: frontend=")), "{full}");
            assert!(full.contains("\n  requests=1 glitches=0\n"), "{full}");
            assert!(full.contains("\n  srtt=") && full.contains("\n  local_addr=127.0.0.1:"), "{full}");
            // The figures move on between two calls: only the shape is the same.
            let again = api(admin, &format!("show quic full {conn}"), Some("token"));
            assert_eq!(again.lines().next(), full.lines().next());
            assert!(!api(admin, "show quic be", Some("token")).contains(&conn));
            assert!(!api(admin, "show quic clo", Some("token")).contains(&conn));
            assert_eq!(api(admin, "show quic", None), "Permission denied\n");
            conn
        })
        .await;

        // The request ends with the answer; the connection is still open.
        answer.send(()).unwrap();
        assert_eq!(c.read(id).await.status, 200);
        c.close();
        let mine = conn.clone();
        let gone = client(move || {
            let since = Instant::now();
            loop {
                let all = api(admin, "show quic all", Some("token"));
                if !all.contains(&mine) {
                    return all;
                }
                assert!(since.elapsed() < Duration::from_secs(20), "still listed: {all}");
                std::thread::sleep(Duration::from_millis(5));
            }
        })
        .await;
        assert!(!gone.contains(&conn), "{gone}");
        assert_eq!(gone.lines().count(), 1, "only the legend is left: {gone}");
    });
}
