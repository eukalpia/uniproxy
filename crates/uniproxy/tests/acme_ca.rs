//! A small ACME certificate authority for the tests of the binary: RFC 8555 over HTTPS on
//! localhost, with a test root. HTTP-01 is checked for real: the authority connects to the
//! proxy's HTTP port and reads the token. DNS-01 is taken on trust once the challenge is posted,
//! so a test can see when the proxy answers it. Certificates carry the names of the order and the
//! public key of the CSR.
//!
//! The JSON is read and written by hand: the tests of this crate have no JSON library, and the
//! CA needs only a few fields.

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PublicKeyData, SignatureAlgorithm};
use uniproxy_buf::Buf;
use uniproxy_rt::{TcpListener, TcpStream};
use uniproxy_tls::{CertStore, TlsStream, server_config};

/// The state the test reads and changes while the authority runs.
#[derive(Default)]
pub struct State {
    /// The proxy's HTTP port, where HTTP-01 is checked.
    pub http_port: u16,
    /// Tells this authority's tokens from another's.
    pub serial: u32,
    /// While set, a challenge is not validated (the authorization stays pending).
    pub hold: bool,
    /// Every order: its names and the certificate once issued.
    pub orders: Vec<Order>,
    /// Every challenge POST, as the name it is for, in arrival order.
    pub challenge_posts: Vec<String>,
    /// Every certificate issued, leaf DER, in order.
    pub issued: Vec<Vec<u8>>,
    /// The time in which it wants its certificates to be renewed (RFC 9773), as (start, end). `None`: it knows
    /// nothing of that.
    pub renewal: Option<(&'static str, &'static str)>,
    /// The certificates that it was asked about, by their ids.
    pub renewals_asked: Vec<String>,
    authz: Vec<Authz>,
}

#[derive(Clone)]
pub struct Order {
    pub names: Vec<String>,
    /// The id of the certificate whose place this one takes.
    pub replaces: Option<String>,
    pub authz: Vec<usize>,
    pub cert: Option<Vec<u8>>,
}

#[derive(Clone)]
struct Authz {
    name: String,
    token: String,
    /// The challenge the proxy posted: `http` or `dns`.
    posted: Option<&'static str>,
    valid: bool,
}

/// A running authority: its directory URL. Its root is in the file the test gave to `start`.
pub struct Ca {
    pub url: String,
    pub root_pem: String,
    pub state: Arc<Mutex<State>>,
}

/// Starts the authority on a thread of its own. `root` is where its root certificate is written
/// (the proxy reads it through `UNIPROXY_ACME_CA_ROOT`). `hold`: challenges are not validated until
/// the test clears it.
pub fn start(http_port: u16, root: &Path, hold: bool) -> Ca {
    let root_key = KeyPair::generate().expect("root key");
    let mut params = CertificateParams::new(vec!["uniproxy test ACME CA".to_string()]).expect("root params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(params, root_key).expect("root");
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
        .expect("leaf params")
        .signed_by(&leaf_key, &issuer)
        .expect("leaf");
    let store = CertStore::from_pem(leaf.pem().as_bytes(), leaf_key.serialize_pem().as_bytes()).expect("store");
    let cfg = server_config(Arc::new(store), &[]).expect("server config");
    let root_pem = issuer.pem();
    std::fs::write(root, &root_pem).expect("root file");

    static SERIAL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let serial = SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let state = Arc::new(Mutex::new(State { http_port, serial, hold, ..State::default() }));
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let shared = state.clone();
    std::thread::spawn(move || {
        uniproxy_rt::block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
            // The URLs the directory names are below this one (`localhost`: the test root is for it).
            let base = format!("https://localhost:{}", listener.local_addr().expect("addr").port());
            tx.send(base.clone()).unwrap();
            let issuer = Rc::new(issuer);
            while let Ok((tcp, _)) = listener.accept().await {
                uniproxy_rt::spawn(serve(tcp, cfg.clone(), issuer.clone(), shared.clone(), base.clone()));
            }
        });
    });
    let base = rx.recv().expect("the authority starts");
    Ca { url: format!("{base}/dir"), root_pem, state }
}

/// The result of a request: the status line's code, the headers that matter, the body.
struct Reply {
    status: &'static str,
    headers: Vec<(&'static str, String)>,
    body: String,
}

async fn serve(tcp: TcpStream, cfg: Arc<uniproxy_tls::ServerConfig>, issuer: Rc<CertifiedIssuer<'static, KeyPair>>, state: Arc<Mutex<State>>, base: String) {
    let Ok(tls) = TlsStream::accept(tcp, cfg, Duration::from_secs(5)).await else { return };
    let Some((method, target, body)) = read_request(&tls).await else { return };
    let reply = route(&method, &target, &body, &issuer, &state, &base);
    let mut out = format!("HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n", reply.status, reply.body.len());
    for (n, v) in &reply.headers {
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(&reply.body);
    let (sent, _) = tls.send_all(Buf::from_vec(out.into_bytes())).await;
    if sent.is_ok() {
        let _ = tls.shutdown_write().await;
    }
}

/// Reads the head and the `Content-Length` body of one request.
async fn read_request(tls: &TlsStream) -> Option<(String, String, Vec<u8>)> {
    let mut acc = Vec::new();
    loop {
        if let Some(head_end) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&acc[..head_end]).ok()?;
            let mut lines = head.split("\r\n");
            let mut start = lines.next()?.split(' ');
            let method = start.next()?.to_string();
            let target = start.next()?.to_string();
            let len: usize = lines
                .filter_map(|l| l.split_once(':'))
                .find(|(n, _)| n.trim().eq_ignore_ascii_case("content-length"))
                .map_or(Some(0), |(_, v)| v.trim().parse().ok())?;
            let body_start = head_end + 4;
            if acc.len() >= body_start + len {
                return Some((method, target, acc[body_start..body_start + len].to_vec()));
            }
        }
        let mut buf = Buf::from_vec(vec![0u8; 8192]);
        buf.clear();
        let (n, buf) = tls.recv(buf).await;
        match n {
            Ok(0) | Err(_) => return None,
            Ok(_) => acc.extend_from_slice(buf.as_slice()),
        }
    }
}

fn route(method: &str, target: &str, body: &[u8], issuer: &CertifiedIssuer<'static, KeyPair>, state: &Mutex<State>, base: &str) -> Reply {
    let nonce = |extra: Vec<(&'static str, String)>| {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(1);
        let mut h = vec![("Replay-Nonce", format!("nonce-{}", N.fetch_add(1, Ordering::Relaxed)))];
        h.extend(extra);
        h
    };
    match (method, target) {
        ("GET", "/dir") => {
            let renewal = state.lock().unwrap().renewal.map(|_| format!(",\"renewalInfo\":\"{base}/renewal\"")).unwrap_or_default();
            Reply {
                status: "200 OK",
                headers: vec![],
                body: format!(
                    "{{\"newNonce\":\"{base}/nonce\",\"newAccount\":\"{base}/acct\",\"newOrder\":\"{base}/order\"{renewal}}}"
                ),
            }
        }
        ("GET", path) if path.starts_with("/renewal/") => {
            let mut st = state.lock().unwrap();
            st.renewals_asked.push(path["/renewal/".len()..].to_owned());
            let Some((start, end)) = st.renewal else { return not_found() };
            Reply {
                status: "200 OK",
                headers: vec![("Retry-After", "21600".into())],
                body: format!("{{\"suggestedWindow\":{{\"start\":\"{start}\",\"end\":\"{end}\"}},\"explanationURL\":\"https://ca.test/why\"}}"),
            }
        }
        ("HEAD", "/nonce") => Reply { status: "200 OK", headers: nonce(vec![]), body: String::new() },
        ("POST", "/acct") => Reply {
            status: "201 Created",
            headers: nonce(vec![("Location", format!("{base}/acct/1"))]),
            body: "{\"status\":\"valid\"}".into(),
        },
        ("POST", "/order") => {
            let payload = payload_of(body);
            let names = values_of(&payload);
            let mut st = state.lock().unwrap();
            let id = st.orders.len();
            let mut authz = Vec::new();
            for name in &names {
                let a = st.authz.len();
                // Tokens are unique across authorities: the proxy keeps one store for all of them.
                let token = format!("token-{}-{a}", st.serial);
                st.authz.push(Authz { name: name.clone(), token, posted: None, valid: false });
                authz.push(a);
            }
            let urls: Vec<String> = authz.iter().map(|a| format!("\"{base}/authz/{a}\"")).collect();
            let ids: Vec<String> = names.iter().map(|n| format!("{{\"type\":\"{}\",\"value\":\"{n}\"}}", kind_of(n))).collect();
            st.orders.push(Order { names: names.clone(), replaces: string_field(&payload, "replaces"), authz, cert: None });
            Reply {
                status: "201 Created",
                headers: nonce(vec![("Location", format!("{base}/order/{id}"))]),
                body: format!(
                    "{{\"status\":\"pending\",\"identifiers\":[{}],\"authorizations\":[{}],\"finalize\":\"{base}/finalize/{id}\"}}",
                    ids.join(","),
                    urls.join(",")
                ),
            }
        }
        ("POST", path) if path.starts_with("/authz/") => {
            let a: usize = path["/authz/".len()..].parse().unwrap_or(usize::MAX);
            let mut st = state.lock().unwrap();
            let http_port = st.http_port;
            let hold = st.hold;
            let Some(mut authz) = st.authz.get(a).cloned() else { return not_found() };
            // A posted challenge is checked when the authorization is read, unless held. HTTP-01 is
            // checked against the proxy; DNS-01 is taken on trust (see the module docs).
            if let (Some(kind), false, false) = (authz.posted, authz.valid, hold) {
                let ok = kind == "dns" || http01_matches(http_port, &authz.name, &authz.token);
                st.authz[a].valid = ok;
                authz.valid = ok;
            }
            let status = if authz.valid { "valid" } else { "pending" };
            // The authorization of a wildcard names the domain (RFC 8555 7.1.4).
            let (name, wildcard) = authz.name.strip_prefix("*.").map_or((authz.name.as_str(), false), |domain| (domain, true));
            Reply {
                status: "200 OK",
                headers: nonce(vec![]),
                body: format!(
                    "{{\"identifier\":{{\"type\":\"{}\",\"value\":\"{}\"}},\"wildcard\":{wildcard},\"status\":\"{status}\",\"challenges\":[\
                     {{\"type\":\"http-01\",\"status\":\"pending\",\"token\":\"{}\",\"url\":\"{base}/chall/{a}/http\"}},\
                     {{\"type\":\"dns-01\",\"status\":\"pending\",\"token\":\"{}\",\"url\":\"{base}/chall/{a}/dns\"}}]}}",
                    kind_of(name), name, authz.token, authz.token
                ),
            }
        }
        ("POST", path) if path.starts_with("/chall/") => {
            let (a, kind) = match path["/chall/".len()..].split_once('/') {
                Some((a, "http")) => (a.parse().unwrap_or(usize::MAX), "http"),
                Some((a, "dns")) => (a.parse().unwrap_or(usize::MAX), "dns"),
                _ => return not_found(),
            };
            let mut st = state.lock().unwrap();
            let Some(name) = st.authz.get(a).map(|x| x.name.clone()) else { return not_found() };
            st.challenge_posts.push(format!("{kind} {name}"));
            st.authz[a].posted = Some(kind);
            Reply {
                status: "200 OK",
                headers: nonce(vec![("Link", format!("<{base}/authz/{a}>;rel=\"up\""))]),
                body: format!("{{\"type\":\"{kind}-01\",\"status\":\"processing\",\"url\":\"{base}/chall/{a}/{kind}\"}}"),
            }
        }
        ("POST", path) if path.starts_with("/order/") => {
            let id: usize = path["/order/".len()..].parse().unwrap_or(usize::MAX);
            let st = state.lock().unwrap();
            let Some(order) = st.orders.get(id).cloned() else { return not_found() };
            let ready = order.authz.iter().all(|a| st.authz[*a].valid);
            let (status, cert) = match (&order.cert, ready) {
                (Some(_), _) => ("valid", format!(",\"certificate\":\"{base}/cert/{id}\"")),
                (None, true) => ("ready", String::new()),
                (None, false) => ("pending", String::new()),
            };
            Reply {
                status: "200 OK",
                headers: nonce(vec![]),
                body: format!(
                    "{{\"status\":\"{status}\",\"identifiers\":[],\"authorizations\":[],\"finalize\":\"{base}/finalize/{id}\"{cert}}}"
                ),
            }
        }
        ("POST", path) if path.starts_with("/finalize/") => {
            let id: usize = path["/finalize/".len()..].parse().unwrap_or(usize::MAX);
            let mut st = state.lock().unwrap();
            let Some(order) = st.orders.get(id).cloned() else { return not_found() };
            if !order.authz.iter().all(|a| st.authz[*a].valid) {
                return forbidden("the order is not ready");
            }
            let csr = match csr_of(&payload_of(body)) {
                Some(csr) => csr,
                None => return forbidden("no CSR"),
            };
            let Some(point) = public_point(&csr) else { return forbidden("the CSR has no EC public key") };
            let mut params = match CertificateParams::new(order.names.clone()) {
                Ok(p) => p,
                Err(e) => return forbidden(&format!("names: {e}")),
            };
            // (By which it is asked about the certificate later: RFC 9773.)
            params.use_authority_key_identifier_extension = true;
            let key = SpkiPoint(point);
            let leaf = match params.signed_by(&key, issuer) {
                Ok(c) => c,
                Err(e) => return forbidden(&format!("sign: {e}")),
            };
            st.issued.push(leaf.der().to_vec());
            st.orders[id].cert = Some(leaf.der().to_vec());
            Reply {
                status: "200 OK",
                headers: nonce(vec![]),
                body: format!(
                    "{{\"status\":\"valid\",\"identifiers\":[],\"authorizations\":[],\"finalize\":\"{base}/finalize/{id}\",\"certificate\":\"{base}/cert/{id}\"}}"
                ),
            }
        }
        ("POST", path) if path.starts_with("/cert/") => {
            let id: usize = path["/cert/".len()..].parse().unwrap_or(usize::MAX);
            let st = state.lock().unwrap();
            let Some(der) = st.orders.get(id).and_then(|o| o.cert.clone()) else { return not_found() };
            let leaf = pem_of("CERTIFICATE", &der);
            Reply {
                status: "200 OK",
                headers: nonce(vec![("Content-Type", "application/pem-certificate-chain".into())]),
                body: format!("{leaf}{}", issuer.pem()),
            }
        }
        _ => not_found(),
    }
}

fn kind_of(name: &str) -> &'static str {
    if name.parse::<std::net::IpAddr>().is_ok() { "ip" } else { "dns" }
}

fn not_found() -> Reply {
    Reply { status: "404 Not Found", headers: vec![], body: "{\"type\":\"urn:ietf:params:acme:error:malformed\"}".into() }
}

fn forbidden(why: &str) -> Reply {
    Reply {
        status: "403 Forbidden",
        headers: vec![],
        body: format!("{{\"type\":\"urn:ietf:params:acme:error:unauthorized\",\"detail\":\"{why}\"}}"),
    }
}

/// Checks HTTP-01 the way a CA does: a GET to the proxy's port with the name as Host. Returns
/// whether the body starts with the token.
fn http01_matches(port: u16, name: &str, token: &str) -> bool {
    let Ok(mut s) = StdStream::connect(("127.0.0.1", port)) else { return false };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let req = format!("GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
    if s.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out);
    text.starts_with("HTTP/1.1 200") && text.split("\r\n\r\n").nth(1).is_some_and(|b| b.starts_with(token))
}

/// The `payload` of a flattened JWS, decoded.
fn payload_of(jws: &[u8]) -> String {
    let text = String::from_utf8_lossy(jws).into_owned();
    let encoded = string_field(&text, "payload").unwrap_or_default();
    String::from_utf8_lossy(&b64url_decode(&encoded)).into_owned()
}

/// The text of the first `"key":"..."` in `text` (no escapes: the tests send none).
fn string_field(text: &str, key: &str) -> Option<String> {
    let at = text.find(&format!("\"{key}\":\""))? + key.len() + 4;
    let end = text[at..].find('"')?;
    Some(text[at..at + end].to_string())
}

/// Every `"value":"..."` of a payload: the identifiers of a new order.
fn values_of(payload: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = payload;
    while let Some(at) = rest.find("\"value\":\"") {
        rest = &rest[at + 9..];
        let Some(end) = rest.find('"') else { break };
        out.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    out
}

fn csr_of(payload: &str) -> Option<Vec<u8>> {
    Some(b64url_decode(&string_field(payload, "csr")?))
}

fn b64url_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn pem_of(label: &str, der: &[u8]) -> String {
    let body = base64_std::encode(der);
    let lines: Vec<&str> = body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// Standard base64 for PEM bodies.
mod base64_std {
    pub fn encode(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in bytes.chunks(3) {
            let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                if i <= c.len() {
                    out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }
}

/// The point of the CSR's public key: the last BIT STRING of its SubjectPublicKeyInfo, without the
/// unused-bits byte. `None` for anything that is not a DER SEQUENCE holding one.
fn public_point(csr: &[u8]) -> Option<Vec<u8>> {
    // CertificationRequest ::= SEQUENCE { info SEQUENCE { version, subject, spki SEQUENCE, .. }, .. }
    let (outer, _) = tlv(csr)?;
    let (info, _) = tlv(outer)?;
    let mut rest = info;
    let mut spki = None;
    for _ in 0..3 {
        let (v, next) = tlv(rest)?;
        spki = Some(v);
        rest = next;
    }
    let (_, spki_rest) = tlv(spki?)?; // the algorithm identifier
    let (bits, _) = tlv(spki_rest)?;
    (bits.first() == Some(&0)).then(|| bits[1..].to_vec())
}

/// One DER element: its content and what follows it.
fn tlv(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let len_byte = *data.get(1)?;
    let (len, start) = if len_byte < 0x80 {
        (usize::from(len_byte), 2)
    } else {
        let n = usize::from(len_byte & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = data.get(2..2 + n)?;
        (bytes.iter().fold(0usize, |a, b| (a << 8) | usize::from(*b)), 2 + n)
    };
    let end = start.checked_add(len)?;
    Some((data.get(start..end)?, data.get(end..)?))
}

/// The public key for `signed_by`: an EC P-256 point in the SubjectPublicKeyInfo form rcgen writes.
struct SpkiPoint(Vec<u8>);

impl PublicKeyData for SpkiPoint {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}
