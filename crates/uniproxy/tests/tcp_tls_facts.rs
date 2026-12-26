//! A TLS TCP listener whose `session` rule reads the ClientHello (`ssl_fc_cipherlist_hex`): the
//! rule sees the suites the client offered, and only a client that offers the expected one gets
//! through. The proxy runs as a process, from a configuration file; the client is a real TLS client
//! that is given exactly the suites it offers.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use uniproxy_tls::{ClientOptions, RootsChoice, TlsParams, client_config_with};

use crate::support::{free_port, start};

/// Answers every connection with what it has sent, in brackets.
fn echo() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let _ = s.read_to_end(&mut got);
                let _ = s.write_all(&[b"[", &got[..], b"]"].concat());
            });
        }
    });
    port
}

/// Connects with TLS, offering only `suites` (names as the TLS parameters spell them), sends
/// `hi` and reads the answer to the end. Empty when the proxy closed the connection.
fn talk(port: u16, suites: &[&str]) -> String {
    // TLS 1.3 only, so that the suites named are the whole offer.
    let params = TlsParams {
        min: uniproxy_tls::TlsVersion::Tls13,
        max: uniproxy_tls::TlsVersion::Tls13,
        cipher_suites: suites.iter().map(|s| s.to_string()).collect(),
        ..TlsParams::default()
    };
    let options = ClientOptions {
        roots: RootsChoice::DangerousInsecureSkipVerifyForTestBackends,
        alpn: Vec::new(),
        params,
        identity: None,
        crl_pem: None,
        verify_host: None,
        session_reuse: false,
        early_data: false,
    };
    let config = client_config_with(options).unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let conn = rustls::ClientConnection::new(config, name).unwrap();
    // The proxy is a process that starts on its own: wait until it listens.
    let started = std::time::Instant::now();
    let tcp = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(tcp) => break tcp,
            Err(_) if started.elapsed() < Duration::from_secs(10) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("the proxy does not listen: {e}"),
        }
    };
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    // A refused client learns only when it reads: a write may succeed first.
    let _ = tls.write_all(b"hi");
    let _ = tls.flush();
    // The echo answers when its input ends: close the sending side, as close_notify and FIN.
    tls.conn.send_close_notify();
    let _ = tls.flush();
    let _ = tls.sock.shutdown(std::net::Shutdown::Write);
    let mut got = Vec::new();
    let _ = tls.read_to_end(&mut got);
    String::from_utf8_lossy(&got).into_owned()
}

#[test]
fn a_session_rule_sees_the_suites_the_client_offered() {
    let (port, to) = (free_port(), echo());
    let dir = std::env::temp_dir().join(format!("uniproxy-tcp-tls-facts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let text = format!(
        "tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: \"127.0.0.1:{to}\"\n    health: off\n    tls: {{ cert: site.pem, key: site.key }}\n    tcp_request: [\"session reject unless {{ ssl_fc_cipherlist_hex 1303 }}\"]\n"
    );
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("site.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("site.key"), cert.signing_key.serialize_pem()).unwrap();
    // The certificate files are named relative to the configuration, next to it.
    let config = dir.join("uniproxy.yaml");
    std::fs::write(&config, text).unwrap();
    let _running = start(&config);
    // The client that offers the expected suite: answered by the backend.
    let got = talk(port, &["TLS_CHACHA20_POLY1305_SHA256"]);
    assert_eq!(got, "[hi]", "the rule accepts the expected suites");
    // A client that offers another suite is refused by the same rule.
    let refused = talk(port, &["TLS_AES_128_GCM_SHA256"]);
    assert_eq!(refused, "", "the rule refuses the other suites");
    let _ = std::fs::remove_dir_all(dir);
}
