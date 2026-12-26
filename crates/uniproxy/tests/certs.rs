//! The certificates of the HTTPS listener, changed through the runtime API while the proxy runs.
//! A client sees the certificate that is served when its handshake starts; a transaction changes
//! nothing until it is committed; the files on disk do not change.

use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use uniproxy_tls::{RootsChoice, client_config};

use crate::support::{api, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// A self-signed certificate for `name` (both PEM) and its DER.
struct Pems {
    cert: String,
    key: String,
    der: Vec<u8>,
}

fn leaf(name: &str) -> Pems {
    let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    Pems {
        cert: ck.cert.pem(),
        key: ck.signing_key.serialize_pem(),
        der: ck.cert.der().to_vec(),
    }
}

/// The certificate the proxy presents for `name`, as a client that does not check it sees it.
fn seen(port: u16, name: &str) -> Vec<u8> {
    let cfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[]).unwrap();
    let started = Instant::now();
    loop {
        let attempt = (|| -> Result<Vec<u8>, String> {
            let mut sock = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
            sock.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
            let sni = ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
            let mut conn = rustls::ClientConnection::new(Arc::clone(&cfg), sni).map_err(|e| e.to_string())?;
            conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
            let first = conn.peer_certificates().and_then(|c| c.first()).ok_or("no certificate")?;
            Ok(first.as_ref().to_vec())
        })();
        match attempt {
            Ok(der) => return der,
            Err(e) => {
                assert!(started.elapsed() < Duration::from_secs(15), "port {port}: {e}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

/// `set ssl cert <file> <<` with a payload that is `cert` and then `key`.
fn set(file: &str, cert: &str, key: &str) -> String {
    format!("set ssl cert {file} <<\n{cert}{key}\n")
}

#[test]
fn a_transaction_changes_what_clients_see_only_when_committed() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("certs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |n: &str| dir.join(n).display().to_string();
    let (a_cert, a_key) = (path("a.pem"), path("a.key"));
    let (b_cert, b_key) = (path("b.pem"), path("b.key"));
    let a = leaf("a.test");
    let b = leaf("a.test");
    let other_key = leaf("a.test").key;
    std::fs::write(&a_cert, &a.cert).unwrap();
    std::fs::write(&a_key, &a.key).unwrap();
    let site_b = leaf("b.test");
    std::fs::write(&b_cert, &site_b.cert).unwrap();
    std::fs::write(&b_key, &site_b.key).unwrap();

    let (https, admin, http) = (free_port(), free_port(), free_port());
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
         api: {{ token: {TOKEN} }}\n\
         sites:\n  a.test:\n    to: [\"127.0.0.1:9\"]\n    tls: {{ cert: \"{a_cert}\", key: \"{a_key}\" }}\n\
         \x20 b.test:\n    to: [\"127.0.0.1:9\"]\n    tls: {{ cert: \"{b_cert}\", key: \"{b_key}\" }}\n"
    );
    let _running = start(&write_config("certs-runtime", &text));

    // What a client sees at first is the file's certificate.
    assert_eq!(seen(https, "a.test"), a.der);

    let shown = api(admin, TOKEN, &format!("show ssl cert {a_cert}"));
    assert!(shown.starts_with(&format!("Filename: {a_cert}\nStatus: Used\nSerial: ")), "{shown}");
    assert!(shown.contains("Subject Alternative Name: DNS:a.test\n"), "{shown}");
    assert!(!shown.contains("PRIVATE"), "{shown}");
    let listing = api(admin, TOKEN, "show ssl cert");
    assert_eq!(listing, format!("# filename\n{a_cert}\n{b_cert}\n"));

    // A payload that is not PEM, and a key that does not fit, change nothing.
    let broken = api(admin, TOKEN, &format!("set ssl cert {a_cert} <<\nnot a certificate\n\n"));
    assert!(broken.starts_with("Can't load the payload"), "{broken}");
    let mismatch = api(admin, TOKEN, &set(&a_cert, &b.cert, &other_key));
    assert_eq!(mismatch, format!("inconsistencies between private key and certificate loaded '{a_cert}'.\n"));
    assert_eq!(api(admin, TOKEN, &format!("commit ssl cert {a_cert}")), "No ongoing transaction! !\n");
    assert_eq!(seen(https, "a.test"), a.der);

    // A transaction is only seen by `show *`; another file cannot join it; abort drops it.
    assert_eq!(api(admin, TOKEN, &set(&a_cert, &b.cert, &b.key)), format!("Transaction created for certificate {a_cert}!\n"));
    assert!(api(admin, TOKEN, &format!("show ssl cert *{a_cert}")).contains("Status: Uncommitted\n"));
    assert_eq!(api(admin, TOKEN, "show ssl cert"), format!("# transaction\n*{a_cert}\n# filename\n{a_cert}\n{b_cert}\n"));
    assert_eq!(
        api(admin, TOKEN, &set(&b_cert, &b.cert, &b.key)),
        format!("The ongoing transaction is about '{a_cert}' but you are trying to set '{b_cert}'\n")
    );
    assert_eq!(seen(https, "a.test"), a.der);
    assert_eq!(
        api(admin, TOKEN, &format!("abort ssl cert {a_cert}")),
        format!("Transaction aborted for certificate '{a_cert}'!\n")
    );
    assert_eq!(seen(https, "a.test"), a.der);

    // Commit: new handshakes get the new certificate; the file on disk is as it was.
    assert_eq!(api(admin, TOKEN, &set(&a_cert, &b.cert, &b.key)), format!("Transaction created for certificate {a_cert}!\n"));
    assert_eq!(api(admin, TOKEN, &format!("commit ssl cert {a_cert}")), format!("Committing {a_cert}\nSuccess!\n"));
    assert_eq!(seen(https, "a.test"), b.der);
    assert_eq!(std::fs::read_to_string(&a_cert).unwrap(), a.cert);

    // Changing needs the admin level; reading does not; dump is not offered.
    assert_eq!(api(admin, "wrong-token", &set(&a_cert, &a.cert, &a.key)), "Permission denied\n");
    assert_eq!(api(admin, TOKEN, &format!("dump ssl cert {a_cert}")), "'dump ssl cert' is not implemented. Private keys do not leave the process.\n");
    assert_eq!(
        api(admin, TOKEN, &format!("del ssl cert {a_cert}")),
        format!("Can't remove the certificate: certificate '{a_cert}' in use, can't be deleted!\n")
    );
    // A name that begins with an asterisk is asked for with a backslash, as in HAProxy (the
    // command line takes one of the two away).
    api(admin, TOKEN, "new ssl cert *.c.pem");
    let starred = api(admin, TOKEN, "show ssl cert \\\\*.c.pem");
    assert!(starred.ends_with("*.c.pem\nStatus: Empty\n"), "{starred}");
    let _ = std::fs::remove_dir_all(&dir);
}
