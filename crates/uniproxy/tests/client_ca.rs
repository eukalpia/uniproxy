//! The CA files and the CRL files of client authentication, changed through the runtime API while
//! the proxy runs. A site and a TCP listener both read them. A new handshake gets the files as
//! they are committed; a connection that is open goes on; a file that does not parse changes
//! nothing; a session from before a commit is not resumed after it, so a removed CA or a revoked
//! certificate is refused.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer, IsCa, KeyIdMethod, KeyPair, RevokedCertParams, SerialNumber, date_time_ymd};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, HandshakeKind, StreamOwned};
use uniproxy_tls::{RootsChoice, client_config};

use crate::support::{Proc, api, connect, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// The same with the time of its end in the past.
fn expired_client(ca: &Ca, name: &str, serial: u8) -> Client {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
    params.serial_number = Some(SerialNumber::from(vec![serial]));
    (params.not_before, params.not_after) = (date_time_ymd(2020, 1, 1), date_time_ymd(2021, 1, 1));
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    Client { cert: cert.pem(), key: key.serialize_pem(), serial }
}

/// A CA that signs test certificates. Its PEM goes into the CA file.
struct Ca {
    pem: String,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

fn ca(name: &str) -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    // Each CA has its own name: the request names them, and the test tells them apart.
    params.distinguished_name.push(rcgen::DnType::CommonName, name);
    let issuer = CertifiedIssuer::self_signed(params, key).unwrap();
    Ca { pem: issuer.pem(), issuer }
}

/// A client certificate signed by `ca`, with the serial number `serial`.
struct Client {
    cert: String,
    key: String,
    serial: u8,
}

fn client(ca: &Ca, name: &str, serial: u8) -> Client {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
    params.serial_number = Some(SerialNumber::from(vec![serial]));
    let cert = params.signed_by(&key, &ca.issuer).unwrap();
    Client { cert: cert.pem(), key: key.serialize_pem(), serial }
}

/// A revocation list of `ca` that revokes the certificates with these serial numbers.
fn crl(ca: &Ca, revoked: &[u8]) -> String {
    let params = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2099, 1, 1),
        crl_number: SerialNumber::from(vec![1]),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|s| RevokedCertParams {
                serial_number: SerialNumber::from(vec![*s]),
                revocation_time: date_time_ymd(2020, 1, 2),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    };
    params.signed_by(&ca.issuer).unwrap().pem().unwrap()
}

/// A backend that answers every request with a 200.
fn http_backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            });
        }
    });
    port
}

/// A backend that sends back what it reads, once the client ends its side.
fn echo_backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut got = Vec::new();
                let _ = s.read_to_end(&mut got);
                let _ = s.write_all(&[b"[", &got[..], b"]"].concat());
            });
        }
    });
    port
}

/// Files of the test, and the ports of a proxy with a site `m.test` and a TCP listener `t.test`,
/// both asking for client certificates from the CA file `ca`, and the CRL file `crl` if given.
struct Proxy {
    dir: PathBuf,
    https: u16,
    tcp: u16,
    admin: u16,
    _proc: Proc,
}

fn proxy(tag: &str, ca_file: &Path, crl_file: Option<&Path>, ca_names: bool) -> Proxy {
    proxy_with(tag, ca_file, crl_file, ca_names, None)
}

/// As `proxy`, and `verify` is the `ca_verify` file: trusted for chains, not named to the client.
fn proxy_with(tag: &str, ca_file: &Path, crl_file: Option<&Path>, ca_names: bool, verify: Option<&Path>) -> Proxy {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("client-ca-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["m.test".to_string(), "t.test".to_string()]).unwrap();
    let (cert, key) = (dir.join("server.pem"), dir.join("server.key"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let (http, https, tcp, admin) = (free_port(), free_port(), free_port(), free_port());
    let crl_line = crl_file.map(|p| format!(", crl: \"{}\"", p.display())).unwrap_or_default();
    let names = if ca_names { "" } else { ", ca_names: false" };
    let verify_line = verify.map(|p| format!(", ca_verify: \"{}\"", p.display())).unwrap_or_default();
    let client_auth = format!("{{ ca: \"{}\", verify: required{crl_line}{names}{verify_line} }}", ca_file.display());
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", admin: \"127.0.0.1:{admin}\" }}\n\
         api: {{ token: {TOKEN} }}\n\
         sites:\n  m.test:\n    to: [\"127.0.0.1:{}\"]\n    tls: {{ cert: \"{}\", key: \"{}\" }}\n    client_auth: {client_auth}\n\
         tcp:\n  - listen: \"127.0.0.1:{tcp}\"\n    to: \"127.0.0.1:{}\"\n    health: off\n\
         \x20   tls: {{ cert: \"{}\", key: \"{}\", client_auth: {client_auth} }}\n",
        http_backend(),
        cert.display(),
        key.display(),
        echo_backend(),
        cert.display(),
        key.display(),
    );
    let _proc = start(&write_config(&format!("client-ca-{tag}"), &text));
    Proxy { dir, https, tcp, admin, _proc }
}

/// A client that trusts any server and shows `who` (or nothing). Its handshake is made with
/// `cfg`, which keeps the sessions it resumes.
fn config(who: Option<&Client>) -> Arc<ClientConfig> {
    let mut cfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[]).unwrap();
    if let Some(c) = who {
        Arc::make_mut(&mut cfg).client_auth_cert_resolver = Arc::new(rustls::sign::SingleCertAndKey::from(certified(c)));
    }
    cfg
}

fn certified(c: &Client) -> rustls::sign::CertifiedKey {
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(c.key.as_bytes()).unwrap();
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
    rustls::sign::CertifiedKey::new(rustls_pemfile_der(&c.cert), signer)
}

/// The CA names (`root_hint_subjects`) of each certificate request the client got.
type Hints = Arc<std::sync::Mutex<Vec<Vec<Vec<u8>>>>>;

/// Shows `shown` and records what the server asked for.
#[derive(Debug)]
struct Recorder {
    shown: Arc<rustls::sign::CertifiedKey>,
    hints: Hints,
}

impl rustls::client::ResolvesClientCert for Recorder {
    fn resolve(&self, root_hint_subjects: &[&[u8]], _sigschemes: &[rustls::SignatureScheme]) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.hints.lock().unwrap().push(root_hint_subjects.iter().map(|h| h.to_vec()).collect());
        Some(self.shown.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// A client configuration that shows `who` and records the requests.
fn recording(who: &Client) -> (Arc<ClientConfig>, Hints) {
    let hints = Hints::default();
    let mut cfg = client_config(RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[]).unwrap();
    let shown = Arc::new(certified(who));
    Arc::make_mut(&mut cfg).client_auth_cert_resolver = Arc::new(Recorder { shown, hints: hints.clone() });
    (cfg, hints)
}

/// Whether the name `hint` (a DER distinguished name) is in the certificate `der`: a name is
/// encoded the same way wherever it is written.
fn names_in(hint: &[u8], der: &[u8]) -> bool {
    der.windows(hint.len()).any(|w| w == hint)
}

/// The DER of the first certificate of a PEM text.
fn first_der(pem: &str) -> Vec<u8> {
    rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()).next().unwrap().unwrap().to_vec()
}

fn rustls_pemfile_der(pem: &str) -> Vec<rustls::pki_types::CertificateDer<'static>> {
    rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()).map(Result::unwrap).collect()
}

type Tls = StreamOwned<ClientConnection, std::net::TcpStream>;

/// A TLS connection to `port` as `sni`; `None` when the handshake fails.
fn connect_tls(port: u16, sni: &str, cfg: &Arc<ClientConfig>) -> Option<(Tls, HandshakeKind)> {
    let mut sock = connect(port);
    let mut conn = ClientConnection::new(cfg.clone(), ServerName::try_from(sni.to_string()).unwrap()).unwrap();
    conn.complete_io(&mut sock).ok()?;
    let kind = conn.handshake_kind()?;
    Some((StreamOwned::new(conn, sock), kind))
}

/// What a client gets for `request`: the answer, or `None` when the proxy refuses it. In TLS 1.3
/// a refused certificate shows only when the client reads, so the answer is read to its end.
fn ask(port: u16, sni: &str, cfg: &Arc<ClientConfig>, request: &[u8]) -> Option<String> {
    let (mut tls, _) = connect_tls(port, sni, cfg)?;
    tls.write_all(request).ok()?;
    tls.conn.send_close_notify();
    let _ = tls.flush();
    let mut said = Vec::new();
    let _ = tls.read_to_end(&mut said);
    (!said.is_empty()).then(|| String::from_utf8_lossy(&said).into_owned())
}

const SITE: &[u8] = b"GET / HTTP/1.1\r\nHost: m.test\r\nConnection: close\r\n\r\n";
const TCP: &[u8] = b"ping";

/// Whether `who` is served by the site and by the TCP listener right now.
fn served(p: &Proxy, who: &Client) -> (bool, bool) {
    let cfg = config(Some(who));
    let site = ask(p.https, "m.test", &cfg, SITE).is_some_and(|t| t.contains("200 OK"));
    let tcp = ask(p.tcp, "t.test", &cfg, TCP).is_some_and(|t| t == "[ping]");
    (site, tcp)
}

/// `set ssl ca-file|crl-file <file> <<` with `pem` as the payload.
fn set(what: &str, file: &Path, pem: &str) -> String {
    format!("set ssl {what} {} <<\n{pem}\n", file.display())
}

fn command(p: &Proxy, token: &str, text: &str) -> String {
    api(p.admin, token, text)
}

/// Sends `text` on a connection that is open, ends the sending side, and returns the answer.
fn finish(tls: &mut Tls, text: &str) -> String {
    tls.write_all(text.as_bytes()).unwrap();
    tls.conn.send_close_notify();
    let _ = tls.flush();
    let mut said = Vec::new();
    let _ = tls.read_to_end(&mut said);
    String::from_utf8_lossy(&said).into_owned()
}

fn commit(p: &Proxy, what: &str, file: &Path) -> String {
    command(p, TOKEN, &format!("commit ssl {what} {}", file.display()))
}

#[test]
fn a_commit_of_the_ca_file_changes_what_new_handshakes_trust_and_not_what_is_open() {
    let (one, two) = (ca("one CA"), ca("two CA"));
    let (alice, mallory) = (client(&one, "alice", 7), client(&two, "mallory", 9));
    let ca_path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ca-one-{}.pem", std::process::id()));
    std::fs::write(&ca_path, &one.pem).unwrap();
    let p = proxy("ca", &ca_path, None, true);
    let both = format!("{}{}", one.pem, two.pem);

    assert_eq!(served(&p, &alice), (true, true));
    assert_eq!(served(&p, &mallory), (false, false));
    // A connection that is open before the commits goes on through them.
    let mut open = connect_tls(p.tcp, "t.test", &config(Some(&alice))).expect("alice connects").0;

    // A payload that does not parse changes nothing; without a transaction a commit has nothing to commit.
    assert_eq!(command(&p, TOKEN, &set("ca-file", &ca_path, "not a certificate")), "Invalid payload\n");
    assert_eq!(commit(&p, "ca-file", &ca_path), format!("No ongoing transaction! !\nCan't commit {}!\n", ca_path.display()));
    assert_eq!(served(&p, &mallory), (false, false));

    // A transaction is seen by `show *` and changes nothing until it is committed; abort drops it.
    let txn = command(&p, TOKEN, &set("ca-file", &ca_path, &both));
    assert_eq!(txn, format!("transaction created for CA {}!\n", ca_path.display()));
    assert_eq!(served(&p, &mallory), (false, false), "a transaction changes nothing");
    assert!(command(&p, TOKEN, "show ssl ca-file").starts_with("# transaction\n"));
    assert_eq!(
        command(&p, TOKEN, &format!("abort ssl ca-file {}", ca_path.display())),
        format!("Transaction aborted for certificate '{}'!\n", ca_path.display())
    );
    assert_eq!(served(&p, &mallory), (false, false), "abort changes nothing");

    // Commit: new handshakes trust both CAs; the open connection gets its answer as before.
    command(&p, TOKEN, &set("ca-file", &ca_path, &both));
    assert_eq!(commit(&p, "ca-file", &ca_path), format!("Committing {}\nSuccess!\n", ca_path.display()));
    assert_eq!(served(&p, &mallory), (true, true));
    assert_eq!(served(&p, &alice), (true, true));
    assert_eq!(finish(&mut open, "one"), "[one]");
    assert_eq!(std::fs::read_to_string(&ca_path).unwrap(), one.pem, "the file on disk is as it was");

    // Removing a CA: a new handshake no longer trusts it.
    command(&p, TOKEN, &set("ca-file", &ca_path, &two.pem));
    commit(&p, "ca-file", &ca_path);
    assert_eq!(served(&p, &alice), (false, false), "a removed CA is not trusted by a new handshake");
    assert_eq!(served(&p, &mallory), (true, true));

    // `add` appends to the content of the file.
    let added = command(&p, TOKEN, &format!("add ssl ca-file {} <<\n{}\n", ca_path.display(), one.pem));
    assert_eq!(added, format!("transaction created for CA {}!\n", ca_path.display()));
    commit(&p, "ca-file", &ca_path);
    assert_eq!(served(&p, &alice), (true, true));

    // Listing and details.
    assert_eq!(command(&p, TOKEN, "show ssl ca-file"), format!("# filename\n{} - 2 certificate(s)\n", ca_path.display()));
    let shown = command(&p, TOKEN, &format!("show ssl ca-file {}", ca_path.display()));
    assert!(shown.starts_with(&format!("Filename: {}\nStatus: Used\n\nCertificate #1:\nSerial: ", ca_path.display())), "{shown}");
    assert!(shown.contains("\nCertificate #2:\n"), "{shown}");
    assert_eq!(command(&p, TOKEN, &format!("show ssl ca-file {}:3", ca_path.display())), "");
    assert!(command(&p, TOKEN, &format!("show ssl ca-file {}:2", ca_path.display())).contains("\nCertificate #2:\n"));

    // Changing needs the admin level; a file the configuration does not name cannot be changed.
    assert_eq!(command(&p, "wrong-token", &set("ca-file", &ca_path, &both)), "Permission denied\n");
    let other = p.dir.join("other.pem");
    assert_eq!(
        command(&p, TOKEN, &set("ca-file", &other, &both)),
        "Can't replace a CA file which is not referenced by the configuration!\n"
    );
    assert_eq!(
        command(&p, TOKEN, &format!("del ssl ca-file {}", ca_path.display())),
        format!("Can't remove the CA file: CA file '{}' in use, can't be deleted!\n", ca_path.display())
    );
    let _ = std::fs::remove_dir_all(&p.dir);
    let _ = std::fs::remove_file(&ca_path);
}

/// The CA names of the last certificate request the client got.
fn last_request(hints: &Hints) -> Vec<Vec<u8>> {
    hints.lock().unwrap().last().cloned().unwrap_or_default()
}

/// The certificate request names the CA of the file, and the CA that a commit adds or removes.
#[test]
fn the_request_names_the_ca_of_the_file_and_the_new_one_after_a_commit() {
    let (one, two) = (ca("one CA"), ca("two CA"));
    let alice = client(&one, "alice", 7);
    let ca_path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ca-names-{}.pem", std::process::id()));
    std::fs::write(&ca_path, &one.pem).unwrap();
    let p = proxy("names", &ca_path, None, true);
    let (cfg, hints) = recording(&alice);
    let (one_der, two_der) = (first_der(&one.pem), first_der(&two.pem));

    connect_tls(p.https, "m.test", &cfg).expect("alice connects");
    let asked = last_request(&hints);
    assert_eq!(asked.len(), 1, "one CA is named");
    assert!(names_in(&asked[0], &one_der), "the name is that of the CA of the file");

    command(&p, TOKEN, &set("ca-file", &ca_path, &format!("{}{}", one.pem, two.pem)));
    commit(&p, "ca-file", &ca_path);
    connect_tls(p.https, "m.test", &cfg);
    let asked = last_request(&hints);
    assert_eq!(asked.len(), 2, "after the commit both CAs are named");
    assert!(asked.iter().any(|h| names_in(h, &one_der)) && asked.iter().any(|h| names_in(h, &two_der)));

    command(&p, TOKEN, &set("ca-file", &ca_path, &two.pem));
    commit(&p, "ca-file", &ca_path);
    connect_tls(p.https, "m.test", &cfg);
    let asked = last_request(&hints);
    assert_eq!(asked.len(), 1);
    assert!(names_in(&asked[0], &two_der) && !names_in(&asked[0], &one_der), "a removed CA is no longer named");
    let _ = std::fs::remove_dir_all(&p.dir);
    let _ = std::fs::remove_file(&ca_path);
}

/// With `ca_names: false` the request names no CA, and the client sends the certificate anyway.
#[test]
fn without_ca_names_the_request_names_no_ca_and_the_certificate_is_still_checked() {
    let (one, two) = (ca("one CA"), ca("two CA"));
    let (alice, mallory) = (client(&one, "alice", 7), client(&two, "mallory", 9));
    let ca_path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ca-no-names-{}.pem", std::process::id()));
    std::fs::write(&ca_path, &one.pem).unwrap();
    let p = proxy("no-names", &ca_path, None, false);
    let (cfg, hints) = recording(&alice);
    assert_eq!(served(&p, &alice), (true, true));
    connect_tls(p.https, "m.test", &cfg);
    assert!(last_request(&hints).is_empty(), "no CA name in the request");
    assert_eq!(served(&p, &mallory), (false, false), "the certificate is still checked against the CA");
    let _ = std::fs::remove_dir_all(&p.dir);
    let _ = std::fs::remove_file(&ca_path);
}

/// A session resumes between two commits and is not resumed after a commit: its tickets belong
/// to the configuration it was made with. After the CA of its client is removed, the client is
/// refused, even with the session it had.
#[test]
fn a_session_resumes_between_commits_and_not_after_one() {
    let (one, two) = (ca("one CA"), ca("two CA"));
    let alice = client(&one, "alice", 7);
    let ca_path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ca-resume-{}.pem", std::process::id()));
    std::fs::write(&ca_path, &one.pem).unwrap();
    let p = proxy("resume", &ca_path, None, true);
    let cfg = config(Some(&alice));

    // The first connection gets its tickets when the answer is read; the next one resumes.
    let (_, first) = connect_tls(p.https, "m.test", &cfg).expect("alice connects");
    assert_eq!(first, HandshakeKind::Full);
    assert!(ask(p.https, "m.test", &cfg, SITE).is_some());
    let (_, again) = connect_tls(p.https, "m.test", &cfg).expect("alice connects again");
    assert_eq!(again, HandshakeKind::Resumed, "between commits the session resumes");

    // A commit (here one that keeps alice's CA) starts a new configuration: the old session is not resumed.
    command(&p, TOKEN, &set("ca-file", &ca_path, &format!("{}{}", one.pem, two.pem)));
    commit(&p, "ca-file", &ca_path);
    let (_, after) = connect_tls(p.https, "m.test", &cfg).expect("alice connects after the commit");
    assert_eq!(after, HandshakeKind::Full, "a session of the older configuration is not resumed");
    assert!(ask(p.https, "m.test", &cfg, SITE).is_some());
    let (_, resumed) = connect_tls(p.https, "m.test", &cfg).expect("alice resumes");
    assert_eq!(resumed, HandshakeKind::Resumed);

    // Removing alice's CA: the client that had a session is refused on its next connection.
    command(&p, TOKEN, &set("ca-file", &ca_path, &two.pem));
    commit(&p, "ca-file", &ca_path);
    assert!(ask(p.https, "m.test", &cfg, SITE).is_none(), "a removed CA's client is refused");
    let _ = std::fs::remove_dir_all(&p.dir);
    let _ = std::fs::remove_file(&ca_path);
}

/// A CRL file: a revoked certificate is refused by the next handshake, on a site and on a TCP
/// listener alike, also when its session was resumed before the revocation; a payload that is
/// not a CRL changes nothing.
#[test]
fn a_revoked_certificate_is_refused_once_the_crl_file_is_committed() {
    let one = ca("one CA");
    let alice = client(&one, "alice", 7);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("client-crl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (ca_path, crl_path) = (dir.join("ca.pem"), dir.join("crl.pem"));
    std::fs::write(&ca_path, &one.pem).unwrap();
    std::fs::write(&crl_path, crl(&one, &[])).unwrap();
    let p = proxy("crl", &ca_path, Some(&crl_path), true);
    assert_eq!(served(&p, &alice), (true, true));
    let cfg = config(Some(&alice));
    connect_tls(p.https, "m.test", &cfg).expect("alice connects");
    assert!(ask(p.https, "m.test", &cfg, SITE).is_some());
    let (_, resumed) = connect_tls(p.https, "m.test", &cfg).expect("alice resumes");
    assert_eq!(resumed, HandshakeKind::Resumed);

    let revoking = crl(&one, &[alice.serial]);
    assert_eq!(command(&p, TOKEN, &set("crl-file", &crl_path, &revoking)), format!("transaction created for CRL {}!\n", crl_path.display()));
    assert_eq!(served(&p, &alice), (true, true), "a transaction changes nothing");
    assert_eq!(command(&p, TOKEN, &set("crl-file", &crl_path, "not a list")), "Invalid payload\n");
    assert_eq!(served(&p, &alice), (true, true), "a payload that does not parse changes nothing");
    assert_eq!(command(&p, TOKEN, &format!("abort ssl crl-file {}", crl_path.display())), format!("Transaction aborted for certificate '{}'!\n", crl_path.display()));
    command(&p, TOKEN, &set("crl-file", &crl_path, &revoking));
    assert_eq!(commit(&p, "crl-file", &crl_path), format!("Committing {}\nSuccess!\n", crl_path.display()));
    assert_eq!(served(&p, &alice), (false, false), "a revoked certificate is refused on both listeners");
    assert!(ask(p.https, "m.test", &cfg, SITE).is_none(), "the session it resumed before is refused too");

    let shown = command(&p, TOKEN, &format!("show ssl crl-file {}", crl_path.display()));
    assert!(shown.starts_with(&format!("Filename: {}\nStatus: Used\n\nCertificate Revocation List #1:\n", crl_path.display())), "{shown}");
    assert!(shown.contains("Issuer: "), "{shown}");
    assert!(shown.ends_with("Revoked Certificates: 1\n"), "{shown}");
    assert_eq!(command(&p, TOKEN, "show ssl crl-file"), format!("# filename\n{}\n", crl_path.display()));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&p.dir);
}

/// `*` and `*.p.test` ask for certificates; `open.test` and `open.p.test` are more exact, and do
/// not.
#[test]
fn what_a_pattern_asks_for_is_not_asked_by_a_site_with_a_name_of_its_own() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("client-ca-pattern-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(["open.test", "other.test", "open.p.test", "other.p.test"].map(String::from)).unwrap();
    let file = |name: &str, text: String| {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path.display().to_string()
    };
    let ca = ca("pattern");
    let ca_file = file("ca.pem", ca.pem.clone());
    let server = file("server.pem", ck.cert.pem() + &ck.signing_key.serialize_pem());
    let (http, https, to) = (free_port(), free_port(), http_backend());
    let site = |host: &str, auth: &str| format!("  \"{host}\":\n    to: [\"127.0.0.1:{to}\"]\n{auth}");
    let auth = format!("    client_auth: {{ ca: \"{ca_file}\", verify: required }}\n");
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\" }}\ntls: {{ certs: [\"{server}\"] }}\nsites:\n{}{}{}{}",
        site("*", &auth),
        site("open.test", "    tls: auto\n"),
        site("*.p.test", &auth),
        site("open.p.test", "    tls: auto\n"),
    );
    let _running = start(&write_config("client-ca-pattern", &text));
    let served = |host: &str, who: Option<&Client>| {
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        ask(https, host, &config(who), request.as_bytes()).is_some_and(|t| t.contains("200 OK"))
    };
    let alice = client(&ca, "alice", 7);
    for host in ["open.test", "open.p.test"] {
        assert!(served(host, None), "{host}");
    }
    for host in ["other.test", "other.p.test"] {
        assert!(!served(host, None) && served(host, Some(&alice)), "{host}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `ca-file` names a directory: every `.pem`, `.crt` and `.cer` file of it is a CA, and a file
/// that starts with a dot is not.
#[test]
fn a_ca_directory_trusts_every_certificate_in_it_and_skips_dot_files() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("client-ca-dir-{}", std::process::id()));
    let cas = dir.join("cas");
    std::fs::create_dir_all(&cas).unwrap();
    let (first, second, other) = (ca("first.test"), ca("second.test"), ca("other.test"));
    std::fs::write(cas.join("a.pem"), &first.pem).unwrap();
    std::fs::write(cas.join("b.crt"), &second.pem).unwrap();
    std::fs::write(cas.join(".hidden.pem"), &other.pem).unwrap();
    let p = proxy("ca-dir", &cas, None, true);
    assert_eq!(served(&p, &client(&first, "a.test", 1)), (true, true));
    assert_eq!(served(&p, &client(&second, "b.test", 2)), (true, true));
    assert_eq!(served(&p, &client(&other, "c.test", 3)), (false, false));
}

/// `ca_verify`: the CAs of that file complete the chains of client certificates, but the request
/// names only the CAs of `ca`.
#[test]
fn a_ca_verify_file_trusts_its_certificates_and_is_not_named_to_the_client() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("client-ca-verify-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (named, extra, stranger) = (ca("named.test"), ca("extra.test"), ca("stranger.test"));
    let (ca_path, verify_path) = (dir.join("ca.pem"), dir.join("verify.pem"));
    std::fs::write(&ca_path, &named.pem).unwrap();
    std::fs::write(&verify_path, &extra.pem).unwrap();
    let p = proxy_with("verify", &ca_path, None, true, Some(&verify_path));
    assert_eq!(served(&p, &client(&named, "n.test", 1)), (true, true));
    assert_eq!(served(&p, &client(&extra, "e.test", 2)), (true, true));
    assert_eq!(served(&p, &client(&stranger, "s.test", 3)), (false, false));

    let (cfg, hints) = recording(&client(&extra, "e.test", 4));
    assert!(ask(p.https, "m.test", &cfg, SITE).is_some_and(|t| t.contains("200 OK")));
    let asked = last_request(&hints);
    assert!(asked.iter().any(|h| names_in(h, &first_der(&named.pem))), "the named CA is asked");
    assert!(!asked.iter().any(|h| names_in(h, &first_der(&extra.pem))), "the verify CA is not named");
    std::fs::remove_dir_all(&dir).ok();
}

/// A backend that answers with the head of the request that it has got.
fn telling_backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}", head.len());
                // (What comes behind it is read, too: an end with something unread would take the answer back.)
                let _ = s.shutdown(std::net::Shutdown::Write);
                let _ = std::io::copy(&mut s, &mut std::io::sink());
            });
        }
    });
    port
}

/// `ignore_errors`: a client whose certificate has expired comes in, the rules and the log know it, and a
/// client with another error does not.
#[test]
fn an_error_that_is_ignored_is_told_to_the_rules_the_server_and_the_log() {
    let (own, other) = (ca("one CA"), ca("two CA"));
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("client-errors-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, text: &str| {
        std::fs::write(dir.join(name), text).unwrap();
        dir.join(name).display().to_string()
    };
    let ck = rcgen::generate_simple_self_signed(vec!["m.test".to_string(), "strict.test".to_string()]).unwrap();
    let (cert, key) = (file("server.pem", &ck.cert.pem()), file("server.key", &ck.signing_key.serialize_pem()));
    let (ca_file, log) = (file("ca.pem", &own.pem), file("access.log", ""));
    let (https, tcp, backend) = (free_port(), free_port(), telling_backend());
    let site = |name: &str, more: &str| {
        format!(
            "  {name}:\n    to: [\"127.0.0.1:{backend}\"]\n    tls: {{ cert: {cert:?}, key: {key:?} }}\n    client_auth: {{ ca: {ca_file:?}{more} }}\n\
             \x20   http_request:\n      - 'deny deny_status 403 if {{ path /members }} {{ ssl_c_verify,x509_v_err_str -m str X509_V_ERR_CERT_HAS_EXPIRED }}'\n\
             \x20     - 'set-header X-Errors \"%[ssl_c_err]/%[ssl_c_ca_err]/%[ssl_c_ca_err_depth]/%[ssl_c_verify]\"'\n\
             \x20     - 'set-header X-Way verified if {{ ssl_c_r_dn(cn) \"one CA\" }} {{ ssl_c_chain_der -m found }}'\n\
             \x20     - 'set-header X-Way none unless {{ ssl_c_r_dn -m found }} or {{ ssl_c_chain_der -m found }}'\n"
        )
    };
    let text = format!(
        "listen: {{ http: off, https: \"127.0.0.1:{https}\" }}\nlog: {{ access: {log:?}, format: \"%HU %ST %[ssl_c_err]/%[ssl_c_verify]\" }}\n\
         sites:\n{}{}tcp:\n  - listen: \"127.0.0.1:{tcp}\"\n    to: [{{ addr: \"127.0.0.1:{backend}\", proxy_v2: {{ send: [tls] }} }}]\n    health: off\n\
         \x20   tls: {{ cert: {cert:?}, key: {key:?}, client_auth: {{ ca: {ca_file:?}, ignore_errors: [CERT_HAS_EXPIRED] }} }}\n",
        site("m.test", ", ignore_errors: [CERT_HAS_EXPIRED]"),
        site("strict.test", ""),
    );
    let _proc = start(&write_config("client-errors", &text));
    let get = |host: &str, path: &str| format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes();

    let expired = config(Some(&expired_client(&own, "alice", 7)));
    let answer = ask(https, "m.test", &expired, &get("m.test", "/open")).expect("she comes in");
    assert!(answer.to_ascii_lowercase().contains("x-errors: 10/0/0/10"), "{answer}");
    assert!(answer.to_ascii_lowercase().contains("x-way: none"), "nobody has verified the way of hers: {answer}");
    let answer = ask(https, "m.test", &expired, &get("m.test", "/open")).expect("again, with the session");
    assert!(answer.to_ascii_lowercase().contains("x-way: none"), "{answer}");
    let answer = ask(https, "m.test", &expired, &get("m.test", "/members")).expect("a resumed session has the note, too");
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    let good = config(Some(&client(&own, "bob", 8)));
    let answer = ask(https, "m.test", &good, &get("m.test", "/members")).expect("nothing is wrong with his");
    assert!(answer.to_ascii_lowercase().contains("x-errors: 0/0/0/0"), "{answer}");
    assert!(answer.to_ascii_lowercase().contains("x-way: verified"), "{answer}");
    // Not at the site beside it, not with another error, and not without a certificate.
    assert_eq!(ask(https, "strict.test", &expired, &get("strict.test", "/open")), None);
    for who in [Some(client(&other, "mallory", 9)), None] {
        assert_eq!(ask(https, "m.test", &config(who.as_ref()), &get("m.test", "/open")), None);
    }
    // A server that is told of the client hears that the certificate was not verified.
    let verified = |cfg: &Arc<ClientConfig>| {
        let (mut tls, _) = connect_tls(tcp, "m.test", cfg).expect("the listener takes it");
        tls.write_all(b"x").unwrap();
        let mut said = Vec::new();
        let _ = tls.read_to_end(&mut said);
        // PP2_TYPE_SSL, its length, the kind of the client, and then the result.
        let at = said.windows(4).position(|w| w[0] == 0x20 && w[3] == 7).unwrap_or_else(|| panic!("no header with a certificate in {said:?}"));
        said[at + 4..at + 8].to_vec()
    };
    assert_eq!((verified(&expired), verified(&good)), (vec![0, 0, 0, 10], vec![0, 0, 0, 0]));
    let lines = ["/open 200 10/10", "/members 403 10/10", "/members 200 0/0"];
    let since = std::time::Instant::now();
    loop {
        let logged = std::fs::read_to_string(&log).unwrap();
        if lines.iter().all(|line| logged.contains(line)) {
            break;
        }
        assert!(since.elapsed() < std::time::Duration::from_secs(10), "{logged}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::fs::remove_dir_all(&dir).ok();
}
