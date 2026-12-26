//! crt-list lines and `strict_sni` on TCP listeners (`tcp[].tls.crt_lists`), from outside: the
//! handshake alone decides for a line that asks for a client certificate, and the runtime commands
//! change every listener that uses the file.

use std::path::{Path, PathBuf};

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};

use crate::support::tls::{Pems, handshake, leaf, seen, talk};
use crate::support::{api, free_port, start};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Answers every connection with what it has sent, in brackets.
fn echo() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                let mut got = Vec::new();
                let _ = s.read_to_end(&mut got);
                let _ = s.write_all(&[b"[", &got[..], b"]"].concat());
            });
        }
    });
    port
}

/// A directory of the test with these files.
fn dir(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, text) in files {
        std::fs::write(dir.join(file), text).unwrap();
    }
    dir
}

/// A configuration in `dir`: TCP listeners on `ports`, each with the `tls` given, and the admin.
fn config(dir: &Path, ports: &[u16], tls: &str, admin: u16) -> PathBuf {
    let path = dir.join("uniproxy.yaml");
    // One `tcp` list, with an entry for each port; the echo answers what it gets, in brackets.
    let to = echo();
    let mut text = String::from("tcp:\n");
    for port in ports {
        text.push_str(&format!("  - listen: \"127.0.0.1:{port}\"\n    to: \"127.0.0.1:{to}\"\n    health: off\n    tls: {tls}\n"));
    }
    text.push_str(&format!("listen: {{ admin: \"127.0.0.1:{admin}\" }}\napi: {{ token: {TOKEN} }}\n"));
    std::fs::write(&path, text).unwrap();
    path
}

/// A CA, and a client certificate that it signs, for the lines that ask for one.
fn ca_and_client() -> (String, Pems) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["ann.test".to_string()]).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, "ann");
    let cert = params.signed_by(&key, &ca).unwrap();
    (ca.pem(), Pems { cert: cert.pem(), key: key.serialize_pem(), der: cert.der().to_vec() })
}

/// Whether the listener answers `ping` over TLS with the name `name` and the client certificate `own`.
/// In TLS 1.3 the server checks a client certificate after the handshake, so a handshake that succeeds
/// is not enough: a refused client gets no echo.
fn echoed(port: u16, name: &str, own: Option<&Pems>) -> bool {
    handshake(port, name, &[], own).is_some_and(|tls| talk(tls, "ping").contains("[ping]"))
}

/// The peer certificate that a handshake gets, if it succeeds.
fn server_cert(port: u16, name: &str, own: Option<&Pems>) -> Option<Vec<u8>> {
    let tls = handshake(port, name, &[], own)?;
    tls.conn.peer_certificates()?.first().map(|c| c.to_vec())
}

/// A line that asks for a client certificate, on a TCP listener, is refused by the handshake when the
/// client shows none, and served when it shows one of the CA; the other lines are unchanged.
#[test]
fn a_line_with_verify_on_a_tcp_listener_refuses_a_client_without_a_certificate() {
    let (ca_pem, ann) = ca_and_client();
    let [one, secure, rest] = [leaf(&["one.test"]), leaf(&["secure.test"]), leaf(&["rest.test"])];
    let d = dir(
        "tcp-crt-verify",
        &[
            ("one.pem", &one.both()),
            ("secure.pem", &secure.both()),
            ("ca.pem", &ca_pem),
            ("web.list", "one.pem one.test\nsecure.pem [verify required ca-file ca.pem] secure.test\n"),
            ("rest.pem", &rest.both()),
        ],
    );
    let port = free_port();
    let _running = start(&config(&d, &[port], "{ cert: rest.pem, crt_lists: [web.list] }", free_port()));

    assert_eq!(server_cert(port, "one.test", None), Some(one.der.clone()), "a plain line");
    assert!(!echoed(port, "secure.test", None), "no client certificate: refused");
    assert!(echoed(port, "secure.test", Some(&ann)), "with the CA's certificate");
    assert_eq!(server_cert(port, "secure.test", Some(&ann)), Some(secure.der.clone()), "the line's certificate");
    assert_eq!(seen(port, "unknown.test"), Some(rest.der), "the default certificate of the listener");
    let _ = std::fs::remove_dir_all(d);
}

/// `strict_sni` on a TCP listener: a name that no line and no certificate has, and a client without
/// a name, get no certificate.
#[test]
fn strict_sni_on_a_tcp_listener_refuses_an_unknown_name_and_a_nameless_client() {
    let [one, rest] = [leaf(&["one.test"]), leaf(&["rest.test"])];
    let d = dir("tcp-crt-strict", &[("one.pem", &one.both()), ("web.list", "one.pem one.test\n"), ("rest.pem", &rest.both())]);
    let port = free_port();
    let _running = start(&config(&d, &[port], "{ cert: rest.pem, crt_lists: [web.list], strict_sni: true }", free_port()));
    assert_eq!(seen(port, "one.test"), Some(one.der), "a known name is served");
    assert_eq!(seen(port, "unknown.test"), None, "an unknown name is refused");
    assert_eq!(seen(port, "127.0.0.1"), None, "without SNI");
    let _ = std::fs::remove_dir_all(d);
}

/// `add ssl crt-list` and `del ssl crt-list` change every TCP listener that uses the file, and
/// `show ssl sni` lists the name once for each listener.
#[test]
fn a_runtime_line_reaches_every_tcp_listener_that_uses_the_file() {
    let [one, new] = [leaf(&["one.test"]), leaf(&["new.test"])];
    let d = dir("tcp-crt-runtime", &[("one.pem", &one.both()), ("new.pem", &new.both()), ("web.list", "one.pem one.test\n")]);
    let (a, b, admin) = (free_port(), free_port(), free_port());
    let tls = "{ cert: one.pem, crt_lists: [web.list] }";
    let _running = start(&config(&d, &[a, b], tls, admin));
    assert_ne!(seen(a, "new.test"), Some(new.der.clone()), "not named yet: the default answers");

    // The documented sequence: the certificate is in memory before a line names it.
    assert_eq!(api(admin, TOKEN, "new ssl cert new.pem"), "New empty certificate store 'new.pem'!\n");
    assert_eq!(api(admin, TOKEN, &format!("set ssl cert new.pem <<\n{}\n", new.both())), "Transaction created for certificate new.pem!\n");
    assert_eq!(api(admin, TOKEN, "commit ssl cert new.pem"), "Committing new.pem\nSuccess!\n");
    let said = api(admin, TOKEN, "add ssl crt-list web.list new.pem");
    assert_eq!(said, "Inserting certificate 'new.pem' in crt-list 'web.list'\nSuccess!\n");
    assert_eq!(seen(a, "new.test"), Some(new.der.clone()), "the first listener knows the name");
    assert_eq!(seen(b, "new.test"), Some(new.der.clone()), "and so does the second");

    let rows = api(admin, TOKEN, "show ssl sni");
    assert_eq!(rows.matches("new.test").count(), 2, "one row per listener: {rows}");
    let of_one = api(admin, TOKEN, &format!("show ssl sni -f tcp:127.0.0.1:{a}"));
    assert!(of_one.matches("new.test").count() == 1 && of_one.contains(&format!("\ntcp:127.0.0.1:{a}/")), "{of_one}");
    assert_eq!(api(admin, TOKEN, "show ssl sni -f nobody"), "Couldn't find the specified frontend!\n");
    // They hold for centuries.
    assert_eq!(api(admin, TOKEN, "show ssl sni -A -t 30d").lines().count(), 1);

    api(admin, TOKEN, "del ssl crt-list web.list new.pem");
    assert_ne!(seen(a, "new.test"), Some(new.der.clone()), "gone from the first listener");
    assert_ne!(seen(b, "new.test"), Some(new.der.clone()), "and from the second");
    let _ = std::fs::remove_dir_all(d);
}

/// `new ssl ca-file` and `new ssl crl-file` make files that a line added at run time reads;
/// `del ssl ...` removes a file that no line has read, and refuses one that a line reads.
#[test]
fn a_new_ca_file_and_crl_file_serve_an_added_line_and_a_spare_one_is_deleted() {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(params, key).unwrap();
    let client = |serial: u8| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["ann.test".to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from(vec![serial]));
        let cert = params.signed_by(&key, &ca).unwrap();
        Pems { cert: cert.pem(), key: key.serialize_pem(), der: cert.der().to_vec() }
    };
    let (ann, bob) = (client(7), client(9));
    let crl = rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2020, 1, 1),
        next_update: rcgen::date_time_ymd(2099, 1, 1),
        crl_number: rcgen::SerialNumber::from(vec![1]),
        issuing_distribution_point: None,
        revoked_certs: vec![rcgen::RevokedCertParams {
            serial_number: rcgen::SerialNumber::from(vec![9]),
            revocation_time: rcgen::date_time_ymd(2020, 1, 2),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(&ca)
    .unwrap()
    .pem()
    .unwrap();

    let [one, secure] = [leaf(&["one.test"]), leaf(&["secure.test"])];
    let d = dir("tcp-crt-new-ca", &[("one.pem", &one.both()), ("secure.pem", &secure.both()), ("web.list", "one.pem one.test\n")]);
    let (port, admin) = (free_port(), free_port());
    let _running = start(&config(&d, &[port], "{ cert: one.pem, crt_lists: [web.list] }", admin));
    let run = |command: &str| api(admin, TOKEN, command);

    for (kind, label, file, pem) in [("ca-file", "CA", "new-ca.pem", ca.pem()), ("crl-file", "CRL", "new-crl.pem", crl)] {
        assert_eq!(run(&format!("new ssl {kind} {file}")), format!("New {label} file created '{file}'!\n"));
        assert!(run(&format!("show ssl {kind} {file}")).contains("\nStatus: Unused\n"));
        assert_eq!(run(&format!("set ssl {kind} {file} <<\n{pem}\n")), format!("transaction created for {label} {file}!\n"));
        assert!(run(&format!("commit ssl {kind} {file}")).ends_with("Success!\n"));
    }
    run("new ssl cert secure.pem");
    run(&format!("set ssl cert secure.pem <<\n{}\n", secure.both()));
    run("commit ssl cert secure.pem");
    let said = run("add ssl crt-list web.list <<\nsecure.pem [verify required ca-file new-ca.pem crl-file new-crl.pem] secure.test\n");
    assert!(said.ends_with("Success!\n"), "{said}");

    assert!(echoed(port, "secure.test", Some(&ann)), "the new CA signed it");
    assert!(!echoed(port, "secure.test", None), "no certificate");
    assert!(!echoed(port, "secure.test", Some(&bob)), "revoked by the new list");
    for (kind, file) in [("ca-file", "new-ca.pem"), ("crl-file", "new-crl.pem")] {
        assert!(run(&format!("show ssl {kind} {file}")).contains("\nStatus: Used\n"));
        let refused = run(&format!("del ssl {kind} {file}"));
        assert!(refused.contains("in use"), "{refused}");
    }

    // A new file that no line has read is deleted.
    for (kind, label) in [("ca-file", "CA"), ("crl-file", "CRL")] {
        run(&format!("new ssl {kind} spare.pem"));
        assert_eq!(run(&format!("del ssl {kind} spare.pem")), format!("{label} file 'spare.pem' deleted!\n"));
    }
    let _ = std::fs::remove_dir_all(d);
}
