//! TLS on a TCP listener (`tcp[].tls`): the client speaks TLS, the server gets the plain stream.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};

use crate::support::tls::{Pems, handshake, leaf, seen, talk};
use crate::support::{BIN, api, free_port, start};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Answers every connection with what it has sent, in brackets.
fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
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

/// A directory of the test with these files.
fn dir(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (file, text) in files {
        let path = dir.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    dir
}

/// A configuration in `dir` with one TCP listener: its port, the `tls` of it and more lines.
fn config(dir: &Path, port: u16, tls: &str, more: &str) -> PathBuf {
    let path = dir.join("uniproxy.yaml");
    let to = echo();
    let text = format!("tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: \"127.0.0.1:{to}\"\n    health: off\n    tls: {tls}\n{more}");
    std::fs::write(&path, text).unwrap();
    path
}

/// The files are named as they stand next to the configuration, which is not where the proxy runs.
#[test]
fn a_client_gets_the_certificate_for_its_name_and_the_server_the_plain_stream() {
    let [one, two, rest] = [leaf(&["one.test"]), leaf(&["two.test"]), leaf(&["rest.test"])];
    let d = dir("tcp-tls", &[("certs/one.pem", &one.both()), ("certs/two.pem", &two.both()), ("rest.pem", &rest.cert), ("rest.key", &rest.key)]);
    let (port, admin) = (free_port(), free_port());
    let more = format!("listen: {{ admin: \"127.0.0.1:{admin}\" }}\napi: {{ token: {TOKEN} }}\n");
    let _running = start(&config(&d, port, "{ cert: rest.pem, key: rest.key, certs: [certs] }", &more));

    let tls = handshake(port, "one.test", &[], None).expect("a handshake");
    assert_eq!(talk(tls, "a1 LOGIN"), "[a1 LOGIN]");
    assert_eq!(seen(port, "one.test"), Some(one.der));
    assert_eq!(seen(port, "two.test"), Some(two.der));
    assert_eq!(seen(port, "unknown.test"), Some(rest.der.clone()));
    assert_eq!(seen(port, "127.0.0.1"), Some(rest.der), "without SNI");

    // The certificate changes while it runs, as that of a site.
    let new = leaf(&["one.test"]);
    let said = api(admin, TOKEN, &format!("set ssl cert certs/one.pem <<\n{}\n", new.both()));
    assert_eq!(said, "Transaction created for certificate certs/one.pem!\n");
    assert_eq!(api(admin, TOKEN, "commit ssl cert certs/one.pem"), "Committing certs/one.pem\nSuccess!\n");
    assert_eq!(seen(port, "one.test"), Some(new.der));
    let _ = std::fs::remove_dir_all(d);
}

#[test]
fn without_a_certificate_for_all_an_unknown_name_is_refused() {
    let one = leaf(&["one.test"]);
    let d = dir("tcp-tls-names", &[("one.pem", &one.both())]);
    let port = free_port();
    let _running = start(&config(&d, port, "{ certs: [one.pem], alpn: [imap] }", ""));
    assert_eq!(seen(port, "one.test"), Some(one.der));
    assert_eq!(seen(port, "unknown.test"), None);
    assert_eq!(seen(port, "127.0.0.1"), None, "without SNI");
    let tls = handshake(port, "one.test", &[b"imap"], None).unwrap();
    assert_eq!(tls.conn.alpn_protocol(), Some(&b"imap"[..]));
    assert!(handshake(port, "one.test", &[b"h2"], None).is_none(), "none of its protocols");
    let _ = std::fs::remove_dir_all(d);
}

/// Who has no certificate of the CA does not get to the server, and the rules see who has.
#[test]
fn clients_show_a_certificate_and_the_rules_read_it() {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let client = |name: &str| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![format!("{name}.test")]).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        let cert = params.signed_by(&key, &ca).unwrap();
        Pems { cert: cert.pem(), key: key.serialize_pem(), der: cert.der().to_vec() }
    };
    let (ann, bob, stranger) = (client("ann"), client("bob"), leaf(&["ann.test"]));
    let d = dir("tcp-mtls", &[("own.pem", &leaf(&["db.test"]).both()), ("ca.pem", &ca.pem())]);
    let port = free_port();
    let rules = "    tcp_request: [\"session reject unless { ssl_c_s_dn(cn) ann } { ssl_fc_sni db.test }\"]\n";
    let _running = start(&config(&d, port, "{ cert: own.pem, client_auth: { ca: ca.pem } }", rules));
    let ask = |own: Option<&Pems>, name: &str| handshake(port, name, &[], own).map(|tls| talk(tls, "hi")).unwrap_or_default();
    assert_eq!(ask(Some(&ann), "db.test"), "[hi]");
    assert_eq!(ask(Some(&bob), "db.test"), "", "a rule refuses the name in the certificate");
    assert_eq!(ask(Some(&ann), "other.test"), "", "a rule refuses the name that was asked for");
    assert_eq!(ask(Some(&stranger), "db.test"), "", "signed by someone else");
    assert_eq!(ask(None, "db.test"), "");
    let _ = std::fs::remove_dir_all(d);
}

/// `--check` reads the files as the start does.
#[test]
fn a_certificate_that_does_not_fit_is_found_by_check() {
    let (one, two) = (leaf(&["one.test"]), leaf(&["two.test"]));
    let d = dir("tcp-tls-check", &[("one.pem", &one.cert), ("one.pem.key", &one.key), ("two.pem", &two.cert), ("empty/.keep", "")]);
    let check = |tls: &str| {
        let out = Command::new(BIN).arg("--check").arg("-c").arg(config(&d, 5001, tls, "")).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (ok, said) = check("{ cert: one.pem }");
    assert!(ok, "{said}");
    for (tls, needle) in [
        ("{ cert: missing.pem }", "tls.cert: missing.pem"),
        ("{ cert: two.pem }", "two.pem.key"),
        ("{ cert: two.pem, key: one.pem.key }", "tls.cert: two.pem"),
        ("{ certs: [empty] }", "tls.certs: empty"),
        ("{ cert: one.pem, client_auth: { ca: missing.pem } }", "client_auth.ca: missing.pem"),
    ] {
        let (ok, said) = check(tls);
        assert!(!ok && said.contains("tcp 127.0.0.1:5001") && said.contains(needle), "{tls}: {said}");
    }
    let _ = std::fs::remove_dir_all(d);
}

/// The name that a client asks for can go on to the server (`sni ssl_fc_sni`), whose certificate
/// has to have it. Here the server is another listener, which takes nobody without a known name.
#[test]
fn the_name_of_the_client_goes_on_to_the_server() {
    let [one, two, lost] = [leaf(&["one.test"]), leaf(&["two.test"]), leaf(&["lost.test"])];
    let ca = format!("{}{}", one.cert, two.cert);
    let d = dir("tcp-tls-sni", &[("one.pem", &one.both()), ("two.pem", &two.both()), ("lost.pem", &lost.both()), ("ca.pem", &ca)]);
    let (port, server) = (free_port(), free_port());
    let front = format!(
        "  - listen: \"127.0.0.1:{server}\"\n    to: \"127.0.0.1:{}\"\n    health: off\n    tls: {{ certs: [one.pem, two.pem, lost.pem] }}\n    \
         log: {{ stdout: true }}\n",
        echo()
    );
    let path = config(&d, port, "{ certs: [one.pem, two.pem, lost.pem] }", "");
    let to_server = format!("to: {{ addr: \"127.0.0.1:{server}\", tls: true }}\n    backend_tls: {{ ca: ca.pem, sni: \"%[ssl_fc_sni]\" }}");
    let text = std::fs::read_to_string(&path).unwrap();
    let to_echo = text.lines().find(|l| l.trim_start().starts_with("to:")).unwrap().trim().to_owned();
    std::fs::write(&path, text.replace(&to_echo, &to_server) + &front.replace("    log: { stdout: true }\n", "")).unwrap();
    let _running = start(&path);
    for name in ["one.test", "two.test"] {
        assert_eq!(talk(handshake(port, name, &[], None).unwrap(), name), format!("[{name}]"));
    }
    // This one is not signed by the CA for servers.
    assert_eq!(talk(handshake(port, "lost.test", &[], None).unwrap(), "x"), "");
    let _ = std::fs::remove_dir_all(d);
}

/// `verify: optional`: a client without a certificate is served, one with a certificate that the
/// CA has not signed is not.
#[test]
fn an_optional_client_certificate_may_be_left_out_but_not_be_a_wrong_one() {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let stranger = leaf(&["ann.test"]);
    let d = dir("tcp-mtls-optional", &[("own.pem", &leaf(&["db.test"]).both()), ("ca.pem", &ca.pem())]);
    let port = free_port();
    let _running = start(&config(&d, port, "{ cert: own.pem, client_auth: { ca: ca.pem, verify: optional } }", ""));
    let ask = |own: Option<&Pems>| handshake(port, "db.test", &[], own).map(|tls| talk(tls, "hi")).unwrap_or_default();
    assert_eq!(ask(None), "[hi]");
    assert_eq!(ask(Some(&stranger)), "", "signed by someone else");
    let _ = std::fs::remove_dir_all(d);
}
