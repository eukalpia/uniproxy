//! `mirror` in the running binary: the copies are counted in the metrics.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use crate::support::{connect, free_port, start_on_one, write_config};

/// Answers every connection with `ok` and closes it.
fn server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let _ = s.read(&mut [0u8; 4096]);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
            });
        }
    });
    port
}

#[test]
fn the_metrics_say_what_has_become_of_the_copies() {
    let (app, mirror, port, admin) = (server(), server(), free_port(), free_port());
    let config = write_config(
        "mirror-metrics",
        &format!(
            "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\nsites:\n  a.test:\n    tls: off\n    to: [\"127.0.0.1:{app}\"]\n    health: off\n    mirror: {{ to: [\"127.0.0.1:{mirror}\"], max_body: 10b }}\n"
        ),
    );
    let _proxy = start_on_one(&config);
    let ask = |port: u16, host: &str, request: &str, body: &str| {
        let mut s = connect(port);
        write!(s, "{request} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut said = String::new();
        s.read_to_string(&mut said).unwrap();
        said
    };
    for body in ["", "short", "longer than ten bytes"] {
        assert!(ask(port, "a.test", "POST /", body).starts_with("HTTP/1.1 200"));
    }
    let began = Instant::now();
    loop {
        let said = ask(admin, "127.0.0.1", "GET /metrics", "");
        let has = |outcome: &str, n: u64| said.contains(&format!("\nuniproxy_mirror_requests_total{{route=\"a.test\",outcome=\"{outcome}\"}} {n}\n"));
        if has("sent", 2) && has("dropped", 1) && has("failed", 0) {
            // The servers of the mirror have numbers of their own.
            assert!(said.contains("a.test.mirror"), "{said}");
            return;
        }
        assert!(began.elapsed() < Duration::from_secs(20), "{said}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
