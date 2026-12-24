//! The access log prints stick-table values: a sample of the tracked entry (`sc0_*`), of the
//! client's entry (`src_*(table)`) and `in_table`, for an HTTP request and for a TCP connection.

use crate::support;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::process::{Command, Stdio};

use support::{BIN, Proc, connect, free_port, write_config};

/// A backend that answers every request with `ok`.
fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut got = [0u8; 4096];
            let _ = s.read(&mut got);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    port
}

/// The lines the program writes to stdout, read by a thread so that a test can wait with a deadline.
type Lines = std::sync::mpsc::Receiver<String>;

/// Starts the program with `config`; its stdout (the access log) comes back as lines.
fn start(name: &str, config: &str) -> (Proc, Lines) {
    let mut child = Command::new(BIN).arg("-c").arg(write_config(name, config)).args(["--threads", "1"]).stdout(Stdio::piped()).spawn().unwrap();
    let out = BufReader::new(child.stdout.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in out.lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    (Proc(child), rx)
}

/// The next line the program writes, within five seconds.
fn next_line(out: &Lines) -> String {
    out.recv_timeout(std::time::Duration::from_secs(5)).expect("a log line")
}

#[test]
fn the_http_log_prints_the_tracked_and_the_client_entry() {
    let (site, http) = (backend(), free_port());
    let config = format!(
        "listen: {{http: \"127.0.0.1:{http}\"}}\n\
         log: {{access: stdout, format: \"%[sc0_http_req_cnt] %[src_http_req_cnt(per_ip)] %[src,in_table(per_ip)] %[src_http_req_rate(per_ip)]\"}}\n\
         stick_tables:\n\
         \x20 per_ip: {{type: ip, size: 1k, expire: 1m, store: [\"http_req_cnt\", \"http_req_rate(10s)\"]}}\n\
         sites:\n\
         \x20 a.test:\n\
         \x20   to: [\"127.0.0.1:{site}\"]\n\
         \x20   health: off\n\
         \x20   http_request:\n\
         \x20     - \"track-sc0 src table per_ip\"\n"
    );
    let (_running, out) = start("stick-log-http", &config);
    for _ in 0..2 {
        let mut c = connect(http);
        c.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut answer = Vec::new();
        c.read_to_end(&mut answer).unwrap();
    }
    // The second request: the entry has counted two requests (this one included).
    let _first = next_line(&out);
    let second = next_line(&out);
    let fields: Vec<&str> = second.split_whitespace().collect();
    let tail = &fields[fields.len() - 4..];
    assert_eq!(tail[0], "2", "sc0_http_req_cnt: {second}");
    assert_eq!(tail[1], "2", "src_http_req_cnt(per_ip): {second}");
    assert_eq!(tail[2], "1", "in_table(per_ip) is true for the client: {second}");
    assert_eq!(tail[3], "2", "src_http_req_rate(per_ip): {second}");
}

#[test]
fn the_tcp_log_prints_the_client_entry() {
    let echo = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                std::thread::spawn(move || {
                    let mut got = [0u8; 64];
                    while let Ok(n @ 1..) = s.read(&mut got) {
                        if s.write_all(&got[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    };
    let listen = free_port();
    let config = format!(
        "log: {{access: stdout, tcp_format: \"%[src_conn_cnt(per_ip)] %[src,in_table(per_ip)] %[src_conn_cur(per_ip)]\"}}\n\
         stick_tables:\n\
         \x20 per_ip: {{type: ip, size: 1k, expire: 1m, store: [\"conn_cnt\", \"conn_cur\"]}}\n\
         tcp:\n\
         \x20 - listen: \"127.0.0.1:{listen}\"\n\
         \x20   to: [\"127.0.0.1:{echo}\"]\n\
         \x20   health: off\n\
         \x20   tcp_request:\n\
         \x20     - \"connection track-sc0 src table per_ip\"\n"
    );
    let (_running, out) = start("stick-log-tcp", &config);
    let mut c = connect(listen);
    c.write_all(b"hi").unwrap();
    let mut got = [0u8; 2];
    c.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hi");
    // The line is written before the connection's entry is given back: conn_cur is still 1 in it.
    drop(c);
    let line = next_line(&out);
    let fields: Vec<&str> = line.split_whitespace().collect();
    let tail = &fields[fields.len() - 3..];
    assert_eq!(tail[0], "1", "src_conn_cnt(per_ip): {line}");
    assert_eq!(tail[1], "1", "in_table(per_ip): {line}");
    assert_eq!(tail[2], "1", "src_conn_cur(per_ip) while the connection is logged: {line}");
}
