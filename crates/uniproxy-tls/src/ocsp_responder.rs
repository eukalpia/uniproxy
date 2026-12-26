//! A responder on a socket of this machine, for the tests: good, slow, too long, or gone.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What the responder does with the next request.
#[derive(Clone)]
pub(crate) enum Mode {
    /// Answers with this body, as 200.
    Answer(Vec<u8>),
    /// Answers after three seconds, which is later than the test's timeout.
    Slow(Vec<u8>),
    /// Answers with more than 64 KiB.
    Long,
    /// Closes the connection without an answer.
    Gone,
}

/// A responder on 127.0.0.1: its URL, and the switch for its mode.
pub(crate) fn responder() -> (String, Arc<Mutex<Mode>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mode = Arc::new(Mutex::new(Mode::Gone));
    let switch = mode.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            read_request(&mut conn);
            let mode = switch.lock().unwrap().clone();
            match mode {
                Mode::Gone => {}
                Mode::Answer(body) => answer(&mut conn, &body),
                Mode::Slow(body) => {
                    std::thread::sleep(Duration::from_secs(3));
                    answer(&mut conn, &body);
                }
                Mode::Long => answer(&mut conn, &vec![b'a'; 70 * 1024]),
            }
        }
    });
    (format!("http://127.0.0.1:{port}/ocsp"), mode)
}

/// Reads the head and the body of one POST.
fn read_request(conn: &mut std::net::TcpStream) {
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !seen.ends_with(b"\r\n\r\n") {
        if conn.read(&mut byte).unwrap_or(0) == 0 {
            return;
        }
        seen.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&seen).to_ascii_lowercase();
    let length: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    let mut body = vec![0u8; length];
    let _ = conn.read_exact(&mut body);
}

fn answer(conn: &mut std::net::TcpStream, body: &[u8]) {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = conn.write_all(head.as_bytes());
    let _ = conn.write_all(body);
}
