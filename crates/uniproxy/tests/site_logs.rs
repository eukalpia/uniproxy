//! Sites with log settings of their own: each line goes where its site says, with its tag and its
//! layout, and nowhere else.

use std::io::{Read, Write};
use std::net::UdpSocket;
use std::path::PathBuf;
use std::time::Duration;

use crate::support::{connect, free_port, start, write_config};

/// A syslog server and its port.
fn syslog() -> (UdpSocket, u16) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let port = s.local_addr().unwrap().port();
    (s, port)
}

/// All it has got.
fn received(s: &UdpSocket) -> Vec<String> {
    let mut buf = [0; 4096];
    let mut all: Vec<String> =
        std::iter::from_fn(|| s.recv(&mut buf).ok().map(|n| String::from_utf8_lossy(&buf[..n]).into_owned())).collect();
    all.sort_by_key(|line| line.rsplit('/').next().unwrap().to_owned());
    all
}

#[test]
fn the_lines_of_a_site_go_where_it_says() {
    let ((common, common_port), (own, own_port), http) = (syslog(), syslog(), free_port());
    let file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("site-logs-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let config = format!(
        "listen: {{ http: \"127.0.0.1:{http}\" }}\n\
         log: {{ access: \"{}\", tag: edge, format: \"%ST %HU\", targets: [\"udp@127.0.0.1:{common_port} local0\"] }}\n\
         sites:\n\
         \x20 plain.test: {{ to: \"127.0.0.1:9\", health: off, tls: off }}\n\
         \x20 own.test: {{ to: \"127.0.0.1:9\", health: off, tls: off, log: {{ targets: [\"udp@127.0.0.1:{own_port} local1\"], tag: api, format: \"own %HU\" }} }}\n\
         \x20 both.test: {{ to: \"127.0.0.1:9\", health: off, tls: off, log: {{ global: true, targets: [\"udp@127.0.0.1:{own_port} local1\"] }} }}\n\
         \x20 silent.test: {{ to: \"127.0.0.1:9\", health: off, tls: off, log: off }}\n",
        file.display()
    );
    let running = start(&write_config("site-logs", &config));
    for (host, path) in [("plain.test", "/1"), ("own.test", "/2"), ("both.test", "/3"), ("silent.test", "/4"), ("unknown.test", "/5")] {
        let mut s = connect(http);
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        s.read_to_end(&mut Vec::new()).unwrap();
    }
    // It writes what it holds before it ends.
    drop(running);

    let common = received(&common);
    assert_eq!(common.len(), 3, "{common:#?}");
    for (line, end) in common.iter().zip([" 503 /1", " 503 /3", " 404 /5"]) {
        assert!(line.contains(" edge[") && line.trim_end().ends_with(end), "{line}");
    }
    let own = received(&own);
    assert_eq!(own.len(), 2, "{own:#?}");
    assert!(own[0].contains(" api[") && own[0].trim_end().ends_with(" own /2"), "{own:#?}");
    assert!(own[1].contains(" edge[") && own[1].trim_end().ends_with(" 503 /3"), "{own:#?}");
    let text = std::fs::read_to_string(&file).unwrap();
    let mut written: Vec<&str> = text.lines().collect();
    written.sort_by_key(|line| line.rsplit('/').next());
    assert_eq!(written, ["503 /1", "503 /3", "404 /5"]);
    let _ = std::fs::remove_file(&file);
}
