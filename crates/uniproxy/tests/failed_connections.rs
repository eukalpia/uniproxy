//! The log lines of clients that get no further than their TLS handshake or their PROXY header.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{ChildStdout, Command, Stdio};
use std::time::Duration;

use uniproxy_quic::{Dialer, Settings};
use uniproxy_rt as rt;
use uniproxy_tls::{RootsChoice, client_config};

use crate::support::tls::leaf;
use crate::support::{BIN, Proc, connect, free_port};

/// Runs `config`, in which `CERT` is a file with a certificate and its key.
fn start(name: &str, config: &str) -> (Proc, BufReader<ChildStdout>, PathBuf) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("all.pem"), leaf(&["one.test"]).both()).unwrap();
    std::fs::write(dir.join("uniproxy.yaml"), config.replace("CERT", "{ cert: all.pem, key: all.pem }")).unwrap();
    let mut child = Command::new(BIN).arg("-c").arg(dir.join("uniproxy.yaml")).args(["--threads", "1"]).stdout(Stdio::piped()).spawn().unwrap();
    let out = BufReader::new(child.stdout.take().unwrap());
    (Proc(child), out, dir)
}

/// A client that sends `text`, says that this was all, and waits until the proxy closes.
fn sends(port: u16, text: &str) {
    let mut c = connect(port);
    let _ = c.write_all(text.as_bytes()).and_then(|()| c.shutdown(Shutdown::Write));
    let _ = c.read_to_end(&mut Vec::new());
}

#[test]
fn each_failure_has_its_reason_and_who_only_looks_is_left_out() {
    let [http, https, tls, quiet, behind] = [(); 5].map(|()| free_port());
    let tcp = |port: u16, more: &str| format!("  - {{ listen: \"127.0.0.1:{port}\", to: \"127.0.0.1:9\", health: off, {more} }}\n");
    let config = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\" }}\n\
         log: {{ access: stdout, error_format: \"%ft %fp %ci %[fc_err] %[fc_err_name]\" }}\n\
         sites:\n  one.test: {{ to: \"127.0.0.1:9\", health: off, tls: CERT }}\n\
         tcp:\n{}{}{}",
        tcp(tls, "tls: CERT"),
        tcp(quiet, "tls: CERT, dontlog_null: true"),
        tcp(behind, "accept_proxy: true"),
    );
    let (_p, mut out, dir) = start("failed", &config);
    let mut told = || {
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        line.trim_end().to_owned()
    };
    let of = |port: u16, rest: &str| format!("tcp:127.0.0.1:{port} {port} 127.0.0.1 {rest}");

    sends(tls, "GET / HTTP/1.1\r\n\r\n");
    assert_eq!(told(), of(tls, "34 SSL_HANDSHAKE"));
    sends(tls, "");
    assert_eq!(told(), of(tls, "24 SSL_EMPTY"));
    sends(behind, "hello");
    assert_eq!(told(), of(behind, "15 PRX_NOT_HDR"));
    sends(behind, "PROXY TCP4 here there 1 2\r\n");
    assert_eq!(told(), of(behind, "16 PRX_BAD_HDR"));
    // The first one is not told of.
    sends(quiet, "");
    sends(quiet, "not TLS at all");
    assert_eq!(told(), of(quiet, "34 SSL_HANDSHAKE"));
    sends(https, "");
    sends(https, "not TLS at all");
    assert_eq!(told(), format!("https {https} 127.0.0.1 34 SSL_HANDSHAKE"));
    let _ = std::fs::remove_dir_all(dir);
}

/// Over QUIC the handshake is part of the connection, and fails with it.
#[test]
fn a_client_of_http3_that_does_not_trust_us_is_told_of() {
    let https = free_port();
    let config = format!(
        "listen: {{ http: off, https: \"127.0.0.1:{https}\", http3: on }}\n\
         log: {{ access: stdout, error_format: \"%ft %fp %ci %[fc_err] %[fc_err_name]\" }}\n\
         sites:\n  one.test: {{ to: \"127.0.0.1:9\", health: off, tls: CERT }}\n"
    );
    let (_p, mut out, dir) = start("failed-quic", &config);
    drop(connect(https)); // it listens
    rt::block_on(async {
        let dialer = Dialer::new(false, Settings::default()).unwrap();
        let tls = dialer.tls(client_config(RootsChoice::WebPki, &[b"h3"]).unwrap()).unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], https));
        assert!(dialer.connect(addr, "one.test", &tls).await.is_err());
        rt::sleep(Duration::from_millis(100)).await; // the client says why
    });
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line.trim_end(), format!("https {https} 127.0.0.1 34 SSL_HANDSHAKE"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn syslog_gets_the_short_line_with_its_structured_data() {
    let syslog = UdpSocket::bind("127.0.0.1:0").unwrap();
    syslog.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = free_port();
    let config = format!(
        "log:\n  access: off\n  separate_errors: true\n  targets: [\"udp@{} format rfc5424 local0\"]\n\
         \x20 format_sd: \"[x@1 why=\\\"%[fc_err_str]\\\" where=\\\"%ft\\\"]\"\n\
         tcp:\n  - {{ listen: \"127.0.0.1:{port}\", to: \"127.0.0.1:9\", health: off, accept_proxy: true }}\n",
        syslog.local_addr().unwrap(),
    );
    let (_p, _out, dir) = start("failed-syslog", &config);
    sends(port, "hello");
    let mut line = [0; 1024];
    let n = syslog.recv(&mut line).unwrap();
    let line = String::from_utf8_lossy(&line[..n]).into_owned();
    let why = "Received something which does not look like a PROXY protocol header";
    // local0 is 16 * 8, err 3.
    assert!(line.starts_with("<131>1 "), "{line}");
    assert!(line.contains(&format!(" - [x@1 why=\"{why}\" where=\"tcp:127.0.0.1:{port}\"] ")), "{line}");
    assert!(line.ends_with(&format!(" tcp:127.0.0.1:{port} {why}\n")), "{line}");
    let _ = std::fs::remove_dir_all(dir);
}
