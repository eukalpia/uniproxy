//! `tls.keylog` of the whole program: the log has the keys of both sides of a request, and without the setting it has none.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use uniproxy_tls::{RootsChoice, client_config};

use crate::support::{connect, free_port, start, tls, write_config};

/// The line of the key log that says how the client encrypts, as Wireshark reads it.
#[derive(Debug, Default)]
struct Told(Mutex<String>);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl rustls::KeyLog for Told {
    fn log(&self, label: &str, random: &[u8], secret: &[u8]) {
        if label == "CLIENT_TRAFFIC_SECRET_0" {
            *self.0.lock().unwrap() = format!("{} {}", hex(random), hex(secret));
        }
    }
}

fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = s.read(&mut [0; 4096]);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    port
}

/// The lines of the log after one request that goes through two sites of the proxy, over TLS each time; and what the
/// client says of its keys.
fn log_of(tag: &str, keylog: bool) -> (Vec<String>, String) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("keylog-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.pem"), tls::leaf(&["a.test"]).both()).unwrap();
    let (https, inner, log) = (free_port(), free_port(), dir.join("access.log"));
    let keys = |side: &str| format!("%[ssl_{side}_client_random,hex,lower] %[ssl_{side}_client_traffic_secret_0]");
    let text = format!(
        "listen: {{ http: off, https: \"127.0.0.1:{https}\", more: {{ inner: {{ address: \"127.0.0.1:{inner}\", tls: true }} }} }}\n\
         tls: {{ certs: [{:?}], keylog: {keylog} }}\n\
         log: {{ access: {log:?}, format: \"client {} server {} end\" }}\n\
         sites:\n  a.test:\n    to: \"https://127.0.0.1:{inner}\"\n    backend_tls: {{ verify: false, sni: a.test }}\n  \"a.test@inner\":\n    to: \"127.0.0.1:{}\"\n",
        dir.join("a.pem"),
        keys("fc"),
        keys("bc"),
        backend(),
    );
    let _proc = start(&write_config(&format!("keylog-{tag}"), &text));
    let told = Arc::new(Told::default());
    let mut config = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"http/1.1"]).unwrap();
    Arc::make_mut(&mut config).key_log = told.clone();
    let mut sock: TcpStream = connect(https);
    let mut conn = rustls::ClientConnection::new(config, ServerName::try_from("a.test").unwrap()).unwrap();
    let mut stream = rustls::Stream::new(&mut conn, &mut sock);
    stream.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let since = Instant::now();
    let lines = loop {
        let lines: Vec<String> = std::fs::read_to_string(&log).unwrap_or_default().lines().map(str::to_owned).collect();
        if lines.len() >= 2 {
            break lines;
        }
        assert!(since.elapsed() < Duration::from_secs(10), "{lines:?}");
        std::thread::sleep(Duration::from_millis(20));
    };
    std::fs::remove_dir_all(&dir).ok();
    let told = told.0.lock().unwrap().clone();
    (lines, told)
}

#[test]
fn the_log_has_the_keys_of_both_sides_when_the_operator_says_so() {
    let (lines, told) = log_of("on", true);
    let outer = lines.iter().find(|line| line.contains(&told)).unwrap_or_else(|| panic!("{lines:?} without {told}"));
    // What the outer site has with its server is what the inner one has with its client.
    let of_server = outer.split(" server ").nth(1).unwrap().strip_suffix(" end").unwrap();
    assert_eq!(of_server.len(), 64 + 1 + told.split(' ').nth(1).unwrap().len(), "{outer}");
    assert!(lines.iter().any(|line| line.starts_with(&format!("client {of_server} server"))), "{lines:?}");
}

#[test]
fn without_the_setting_the_log_has_no_keys() {
    let (lines, _) = log_of("off", false);
    for line in lines {
        assert!(line.split_whitespace().filter(|word| *word != "-").eq(["client", "server", "end"]), "{line}");
    }
}
