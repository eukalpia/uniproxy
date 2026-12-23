//! `tls.certs` entries `{cert, key}`: a certificate whose key is in another file is served like
//! the others, and a key file that does not fit the certificate stops the start, naming the file.

use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use uniproxy_tls::{RootsChoice, client_config};

use crate::support::{BIN, free_port, start, write_config};

fn cert(name: &str) -> (String, String, Vec<u8>) {
    let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    (ck.cert.pem(), ck.signing_key.serialize_pem(), ck.cert.der().to_vec())
}

/// The certificate the proxy shows for `name`, or `None` when the handshake is refused.
fn seen(port: u16, name: &str) -> Option<Vec<u8>> {
    let cfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[]).unwrap();
    let started = Instant::now();
    loop {
        let attempt = TcpStream::connect(("127.0.0.1", port)).and_then(|mut sock| {
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let sni = ServerName::try_from(name.to_string()).unwrap();
            let mut conn = rustls::ClientConnection::new(Arc::clone(&cfg), sni).unwrap();
            conn.complete_io(&mut sock).map(|_| conn.peer_certificates().and_then(|c| c.first()).map(|c| c.as_ref().to_vec()))
        });
        match attempt {
            Ok(der) => return der,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                assert!(started.elapsed() < Duration::from_secs(15), "port {port}: {e}");
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p
}

fn config(https: u16, admin: u16, http: u16, certs: &str) -> String {
    format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
         tls: {{ certs: [{certs}] }}\n\
         sites:\n  a.test:\n    to: [\"127.0.0.1:9\"]\n"
    )
}

#[test]
fn a_key_in_another_file_is_served_with_its_certificate() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cert-pair-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("keys")).unwrap();
    let a = cert("a.test");
    let a_pem = write(&dir, "a.pem", &a.0);
    write(&dir, "keys/a.key", &a.1);
    let (https, admin, http) = (free_port(), free_port(), free_port());
    let certs = format!("{{cert: \"{}\", key: \"{}\"}}", a_pem.display(), dir.join("keys/a.key").display());
    let _running = start(&write_config("cert-pair", &config(https, admin, http, &certs)));
    assert_eq!(seen(https, "a.test"), Some(a.2.clone()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_key_that_does_not_fit_stops_the_start_and_names_the_file() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cert-pair-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = cert("a.test");
    let other = cert("b.test");
    let a_pem = write(&dir, "a.pem", &a.0);
    let wrong_key = write(&dir, "wrong.key", &other.1);
    let (https, admin, http) = (free_port(), free_port(), free_port());
    let certs = format!("{{cert: \"{}\", key: \"{}\"}}", a_pem.display(), wrong_key.display());
    let path = write_config("cert-pair-bad", &config(https, admin, http, &certs));
    let mut child = std::process::Command::new(BIN).arg("-c").arg(&path).args(["--threads", "1"]).stderr(std::process::Stdio::piped()).spawn().unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > Duration::from_secs(15) {
            let _ = child.kill();
            panic!("the process started with a key that does not fit");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success());
    let mut err = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut err).unwrap();
    assert!(err.contains("wrong.key"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
