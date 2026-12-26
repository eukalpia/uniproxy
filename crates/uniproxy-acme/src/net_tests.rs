//! Tests over real loopback TLS: a scripted HTTPS server on `uniproxy-rt` sockets, with the
//! client code under test on the same thread.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use serde_json::{Value, json};
use uniproxy_buf::Buf;
use uniproxy_rt::{TcpListener, TcpStream, block_on, spawn};
use uniproxy_tls::{CertStore, RootsChoice, TlsStream, server_config};

use crate::challenge::ChallengeStore;
use crate::client::{AcmeClient, AcmeConfig};
use crate::error::Error;
use crate::http::{HttpClient, parse_url};

/// The mock server's routing function: a request in, the raw response bytes out.
type Handler = Rc<dyn Fn(&Req) -> Vec<u8>>;

/// A request as the mock server saw it. Header names are lowercased.
pub(crate) struct Req {
    pub(crate) method: String,
    pub(crate) target: String,
    headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Req {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

/// Starts an HTTPS server on 127.0.0.1 for `names`, on the current runtime thread. Returns its
/// address and the CA certificate (PEM) a client must trust.
pub(crate) fn serve(names: &[&str], handler: impl Fn(&Req) -> Vec<u8> + 'static) -> (SocketAddr, String) {
    let ca_key = KeyPair::generate().expect("CA key");
    let mut ca_params = CertificateParams::new(vec!["uniproxy test CA".to_string()]).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA");
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf = CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
        .expect("leaf params")
        .signed_by(&leaf_key, &issuer)
        .expect("leaf");
    let store = CertStore::from_pem(leaf.pem().as_bytes(), leaf_key.serialize_pem().as_bytes()).expect("store");
    let cfg = server_config(Arc::new(store), &[]).expect("server config");

    let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap()).expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handler: Handler = Rc::new(handler);
    spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            spawn(serve_one(tcp, cfg.clone(), handler.clone()));
        }
    });
    (addr, issuer.pem())
}

async fn serve_one(tcp: TcpStream, cfg: Arc<uniproxy_tls::ServerConfig>, handler: Handler) {
    let Ok(tls) = TlsStream::accept(tcp, cfg, Duration::from_secs(5)).await else { return };
    let Some(req) = read_request(&tls).await else { return };
    if req.target == "/hang" {
        uniproxy_rt::sleep(Duration::from_secs(5)).await;
    }
    let resp = handler(&req);
    let (sent, _) = tls.send_all(Buf::from_vec(resp)).await;
    if sent.is_ok() {
        let _ = tls.shutdown_write().await;
    }
}

/// Reads one request: head, then `Content-Length` bytes of body.
async fn read_request(tls: &TlsStream) -> Option<Req> {
    let mut acc = Vec::new();
    loop {
        if let Some(req) = parse_request(&acc) {
            return Some(req);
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

fn parse_request(acc: &[u8]) -> Option<Req> {
    let head_end = acc.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&acc[..head_end]).ok()?;
    let mut lines = head.split("\r\n");
    let mut start = lines.next()?.split(' ');
    let method = start.next()?.to_string();
    let target = start.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':').map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string())))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .map_or(Some(0), |(_, v)| v.parse().ok())?;
    let body_start = head_end + 4;
    if acc.len() < body_start + len {
        return None;
    }
    Some(Req { method, target, headers, body: acc[body_start..body_start + len].to_vec() })
}

/// A raw HTTP/1.1 response with `Content-Length` and `Connection: close`.
pub(crate) fn raw(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for (n, v) in headers {
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// Scripted responses say BASE where the server's own URL goes; the port is known only once the
/// server runs. The length in `Content-Length` changes with it, so it is written again.
pub(crate) fn substitute_base(resp: &[u8], base: &str) -> Vec<u8> {
    let Some(at) = resp.windows(4).position(|w| w == b"\r\n\r\n") else { return resp.to_vec() };
    let head = String::from_utf8_lossy(&resp[..at]).replace("BASE", base);
    let body = String::from_utf8_lossy(&resp[at + 4..]).replace("BASE", base);
    let mut out = String::new();
    for line in head.split("\r\n").filter(|l| !l.to_ascii_lowercase().starts_with("content-length")) {
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    out.into_bytes()
}

pub(crate) fn problem(kind: &str) -> Vec<u8> {
    json!({ "type": format!("urn:ietf:params:acme:error:{kind}"), "detail": "test", "status": 400 })
        .to_string()
        .into_bytes()
}

fn http_client(ca_pem: &str, timeout: Duration) -> HttpClient {
    HttpClient::new(RootsChoice::CustomCaPem(ca_pem.as_bytes().to_vec()), timeout).expect("client")
}

#[test]
fn content_length_body_over_tls() {
    block_on(async {
        let (addr, ca) = serve(&["localhost"], |_| raw("200 OK", &[("X-Test", "yes")], b"hello"));
        let url = parse_url(&format!("https://localhost:{}/x", addr.port())).unwrap();
        let resp = http_client(&ca, Duration::from_secs(5)).request("GET", &url, &[], None).await.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello");
        assert_eq!(resp.header("x-test"), Some("yes"));
    });
}

#[test]
fn chunked_body_over_tls_is_decoded() {
    block_on(async {
        let (addr, ca) = serve(&["localhost"], |_| {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n".to_vec()
        });
        let url = parse_url(&format!("https://localhost:{}/x", addr.port())).unwrap();
        let resp = http_client(&ca, Duration::from_secs(5)).request("GET", &url, &[], None).await.unwrap();
        assert_eq!(resp.body, b"abcdefg");
    });
}

#[test]
fn body_delimited_by_close_over_tls() {
    block_on(async {
        let (addr, ca) = serve(&["localhost"], |_| b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil-close".to_vec());
        let url = parse_url(&format!("https://localhost:{}/x", addr.port())).unwrap();
        let resp = http_client(&ca, Duration::from_secs(5)).request("GET", &url, &[], None).await.unwrap();
        assert_eq!(resp.body, b"until-close");
    });
}

#[test]
fn request_body_reaches_the_server_intact() {
    block_on(async {
        let (addr, ca) = serve(&["localhost"], |req| {
            assert_eq!(req.method, "POST");
            assert_eq!(req.header("content-type"), Some("application/jose+json"));
            raw("200 OK", &[], &req.body)
        });
        let url = parse_url(&format!("https://localhost:{}/echo", addr.port())).unwrap();
        let payload = vec![b'x'; 10_000];
        let resp = http_client(&ca, Duration::from_secs(5))
            .request("POST", &url, &[("Content-Type", "application/jose+json")], Some(&payload))
            .await
            .unwrap();
        assert_eq!(resp.body, payload);
    });
}

#[test]
fn overall_timeout_is_reported() {
    block_on(async {
        let (addr, ca) = serve(&["localhost"], |_| raw("200 OK", &[], b"late"));
        let url = parse_url(&format!("https://localhost:{}/hang", addr.port())).unwrap();
        let started = Instant::now();
        let err = http_client(&ca, Duration::from_millis(300))
            .request("GET", &url, &[], None)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Timeout), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
    });
}

#[test]
fn certificate_for_another_name_is_refused() {
    block_on(async {
        let (addr, ca) = serve(&["other.test"], |_| raw("200 OK", &[], b""));
        let url = parse_url(&format!("https://localhost:{}/x", addr.port())).unwrap();
        let err = http_client(&ca, Duration::from_secs(5)).request("GET", &url, &[], None).await.unwrap_err();
        assert!(matches!(err, Error::Io(_)), "{err:?}");
    });
}

/// Mock ACME CA: the directory, `newNonce` (HEAD) and every POST, which get the scripted
/// responses in order. Every POST
/// records the nonce in its protected header, so tests can check which nonce was used.
pub(crate) struct Script {
    /// Responses to the POSTs, in order. Anything after the script runs out is a 500.
    pub(crate) posts: RefCell<VecDeque<Vec<u8>>>,
    pub(crate) nonces_seen: RefCell<Vec<String>>,
    /// The whole JWS of every POST /acct, as the CA received it.
    pub(crate) acct_bodies: RefCell<Vec<Value>>,
    /// Every POST, with its path, in order.
    pub(crate) seen: RefCell<Vec<(String, Value)>>,
    pub(crate) heads: RefCell<u32>,
}

pub(crate) fn acme_ca(script: Vec<Vec<u8>>) -> (SocketAddr, String, Rc<Script>) {
    let state = Rc::new(Script {
        posts: RefCell::new(script.into()),
        nonces_seen: RefCell::new(Vec::new()),
        acct_bodies: RefCell::new(Vec::new()),
        seen: RefCell::new(Vec::new()),
        heads: RefCell::new(0),
    });
    let st = state.clone();
    let (addr, ca) = serve(&["localhost"], move |req| {
        let base = format!("https://{}", req.header("host").unwrap_or("localhost"));
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/dir") => raw(
                "200 OK",
                &[],
                json!({
                    "newNonce": format!("{base}/nonce"),
                    "newAccount": format!("{base}/acct"),
                    "newOrder": format!("{base}/order"),
                })
                .to_string()
                .as_bytes(),
            ),
            ("HEAD", "/nonce") => {
                let mut heads = st.heads.borrow_mut();
                *heads += 1;
                raw("200 OK", &[("Replay-Nonce", &format!("head-{heads}"))], b"")
            }
            ("POST", path) => {
                let jws: Value = serde_json::from_slice(&req.body).expect("JWS JSON");
                let prot = URL_SAFE_NO_PAD.decode(jws["protected"].as_str().unwrap()).unwrap();
                let prot: Value = serde_json::from_slice(&prot).unwrap();
                st.nonces_seen.borrow_mut().push(prot["nonce"].as_str().unwrap().to_string());
                if path == "/acct" {
                    st.acct_bodies.borrow_mut().push(jws.clone());
                }
                st.seen.borrow_mut().push((path.to_string(), jws));
                let resp = st.posts.borrow_mut().pop_front().unwrap_or_else(|| raw("500 Internal Server Error", &[], b"script ran out"));
                substitute_base(&resp, &base)
            }
            _ => raw("404 Not Found", &[], b""),
        }
    });
    (addr, ca, state)
}

/// Creates the account against the mock CA. Returns the client's result.
pub(crate) async fn new_client(addr: SocketAddr, ca: &str, dir: &std::path::Path) -> Result<AcmeClient, Error> {
    let mut cfg = AcmeConfig::new(format!("https://localhost:{}/dir", addr.port()), dir, ChallengeStore::new());
    cfg.roots = RootsChoice::CustomCaPem(ca.as_bytes().to_vec());
    cfg.agree_to_terms = true;
    cfg.request_timeout = Duration::from_secs(5);
    AcmeClient::new(cfg).await
}

pub(crate) fn state_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("uniproxy-acme-net-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

pub(crate) fn account_created() -> Vec<u8> {
    raw("201 Created", &[("Location", "https://localhost/acct/7"), ("Replay-Nonce", "after-201")], b"{}")
}

#[test]
fn bad_nonce_is_retried_with_the_nonce_from_the_error() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![
            raw("400 Bad Request", &[("Replay-Nonce", "fresh-from-error")], &problem("badNonce")),
            account_created(),
        ]);
        let dir = state_dir("badnonce");
        let client = new_client(addr, &ca, &dir).await.expect("account created after one badNonce retry");
        assert_eq!(client.account_url(), Some("https://localhost/acct/7"));
        assert_eq!(*state.heads.borrow(), 1, "one newNonce fetch: the rest came from Replay-Nonce");
        assert_eq!(*state.nonces_seen.borrow(), ["head-1", "fresh-from-error"]);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Only a success is one: where a redirect leads is no account.
#[test]
fn a_redirect_is_not_followed_and_is_no_answer() {
    block_on(async {
        let (addr, ca, _) = acme_ca(vec![raw("302 Found", &[("Location", "https://elsewhere.test/login"), ("Replay-Nonce", "n")], b"")]);
        let dir = state_dir("redirect");
        let err = new_client(addr, &ca, &dir).await.err().expect("no account");
        assert!(matches!(&err, Error::Status { status: 302, .. }), "{err:?}");
        let again = crate::account::load_meta(&dir).unwrap();
        assert!(again.is_none(), "nothing of it is kept");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn a_ca_that_refuses_its_own_nonces_is_asked_for_others_but_not_for_ever() {
    block_on(async {
        let refused = |nonce: &str| raw("400 Bad Request", &[("Replay-Nonce", nonce)], &problem("badNonce"));
        let (addr, ca, state) = acme_ca(vec![refused("n1"), refused("n2"), refused("n3"), account_created()]);
        let dir = state_dir("badnonce2");
        new_client(addr, &ca, &dir).await.expect("the fourth is good");
        assert_eq!(*state.nonces_seen.borrow(), ["head-1", "n1", "head-2", "head-3"]);
        let _ = std::fs::remove_dir_all(&dir);

        let (addr, ca, state) = acme_ca((0..20).map(|_| refused("n")).collect());
        let dir = state_dir("badnonce3");
        let err = new_client(addr, &ca, &dir).await.err().expect("no nonce is good");
        assert!(matches!(&err, Error::Problem(p) if p.is_bad_nonce()), "{err:?}");
        assert_eq!(state.nonces_seen.borrow().len(), 6);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn rate_limited_with_long_retry_after_is_not_waited_out() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![
            raw("429 Too Many Requests", &[("Retry-After", "301")], &problem("rateLimited")),
            account_created(),
        ]);
        let dir = state_dir("longwait");
        let started = Instant::now();
        let err = new_client(addr, &ca, &dir).await.err().expect("must not wait 301 s");
        assert!(matches!(&err, Error::Problem(p) if p.is_rate_limited()), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(state.nonces_seen.borrow().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn throttled_then_accepted_with_backoff() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![
            raw("429 Too Many Requests", &[("Retry-After", "0")], &problem("rateLimited")),
            raw("503 Service Unavailable", &[], b"busy"),
            account_created(),
        ]);
        let dir = state_dir("backoff");
        let client = new_client(addr, &ca, &dir).await.expect("succeeds after backoff");
        assert_eq!(client.account_url(), Some("https://localhost/acct/7"));
        assert_eq!(state.nonces_seen.borrow().len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn retry_budget_is_bounded() {
    block_on(async {
        let always_busy: Vec<Vec<u8>> = (0..10)
            .map(|_| raw("503 Service Unavailable", &[("Retry-After", "1")], b"busy"))
            .collect();
        let (addr, ca, state) = acme_ca(always_busy);
        let dir = state_dir("budget");
        let err = new_client(addr, &ca, &dir).await.err().expect("must give up");
        assert!(matches!(&err, Error::Status { status: 503, .. }), "{err:?}");
        // One attempt plus MAX_RETRIES (4) retries.
        assert_eq!(state.nonces_seen.borrow().len(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Where the CA is, is known by its certificate and not by the look-up of its name.
#[test]
fn who_shows_no_good_certificate_does_not_say_where_the_ca_is() {
    block_on(async {
        let (wrong, ca) = serve(&["other.test"], |_| raw("200 OK", &[], b""));
        let (right, ca_too) = serve(&["localhost"], |_| raw("200 OK", &[], b""));
        let url = |addr: SocketAddr| parse_url(&format!("https://localhost:{}/dir", addr.port())).unwrap();
        // (Each has roots of its own, and `localhost` stands for the CA and for what is here.)
        for (addr, roots, is_known) in [(wrong, ca, false), (right, ca_too, true)] {
            let http = http_client(&roots, Duration::from_secs(5)).of_ca(&url(addr));
            assert_eq!(http.request("GET", &url(addr), &[], None).await.is_ok(), is_known);
            assert_eq!(http.knows_the_ca(), is_known);
        }
    });
}
