//! TLS-ALPN-01 end to end: the client opens a challenge in the process, a real TLS listener of
//! `uniproxy-tls` answers a validation probe with it, and the order completes. Once the order is
//! over, the probe is refused.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_tls::ServerName;
use serde_json::json;
use uniproxy_rt::{TcpListener, TcpStream, block_on, sleep, spawn};
use uniproxy_tls::{ACME_TLS_ALPN, ServedCerts, TLS_1_2_AND_UP, TlsClientStream, TlsStream, alpn_probe_config, server_config_with};

use crate::challenge::ChallengeStore;
use crate::client::{AcmeClient, AcmeConfig, ChallengeType};
use crate::dns01::DnsChallenges;
use crate::error::Error;
use crate::jws::{ec_thumbprint, key_authorization};
use crate::net_tests::{acme_ca, account_created, raw, state_dir};
use uniproxy_tls::RootsChoice;

const TOKEN: &str = "tok-alpn";
const NAME: &str = "a.example.com";

/// The POSTs of an order answered with TLS-ALPN-01. The authorization is pending for two polls,
/// so the challenge stays open for about a second, long enough for a probe.
fn alpn_script() -> Vec<Vec<u8>> {
    let ok = |body: &serde_json::Value| raw("200 OK", &[("Replay-Nonce", "n")], body.to_string().as_bytes());
    let authz_pending = json!({
        "status": "pending",
        "identifier": { "type": "dns", "value": NAME },
        "challenges": [{ "type": "tls-alpn-01", "url": "BASE/chall/1", "token": TOKEN, "status": "pending" }],
    });
    let authz_valid = json!({ "status": "valid", "identifier": { "type": "dns", "value": NAME }, "challenges": [] });
    let order_new = json!({ "status": "pending", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize" });
    let order_ready = json!({ "status": "ready", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize" });
    let processing = json!({ "status": "processing", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize" });
    let order_valid = json!({ "status": "valid", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize", "certificate": "BASE/cert/1" });
    vec![
        account_created(),
        raw("201 Created", &[("Location", "BASE/order/1"), ("Replay-Nonce", "n")], order_new.to_string().as_bytes()),
        ok(&authz_pending),
        ok(&json!({ "status": "processing" })),
        ok(&authz_pending),
        ok(&authz_valid),
        ok(&order_ready),
        ok(&processing),
        ok(&order_valid),
        raw("404 Not Found", &[("Replay-Nonce", "n")], b""),
    ]
}

/// Whether a probe to the listener at `addr` with SNI `NAME` gets the challenge certificate with
/// the digest of `key_auth` in its acmeIdentifier extension.
async fn probe(addr: std::net::SocketAddr, key_auth: &str) -> bool {
    let cfg = alpn_probe_config(&[ACME_TLS_ALPN]).unwrap();
    let Ok(tcp) = TcpStream::connect(addr).await else { return false };
    let Ok(conn) = TlsClientStream::connect(tcp, ServerName::try_from(NAME.to_string()).unwrap(), cfg).await else { return false };
    let Some(der) = conn.peer_cert_der() else { return false };
    let d = ring::digest::digest(&ring::digest::SHA256, key_auth.as_bytes());
    let mut want = vec![0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f, 0x01, 0x01, 0xff, 0x04, 0x22, 0x04, 0x20];
    want.extend_from_slice(d.as_ref());
    der.as_ref().windows(want.len()).any(|w| w == want.as_slice())
}

#[test]
fn an_order_completes_when_a_probe_is_answered_with_the_challenge_and_not_after() {
    block_on(async {
        let (fake, ca, state) = acme_ca(alpn_script());
        let dir = state_dir("alpn-order");

        // The listener of the site: no certificate of its own, so a probe sees only the challenge.
        let served: Arc<ServedCerts> = Arc::new(ServedCerts::default());
        let cfg = server_config_with(served.listener().resolver(), &[b"h2", b"http/1.1"], TLS_1_2_AND_UP).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let cfg = cfg.clone();
                spawn(async move {
                    let _ = TlsStream::accept_with(tcp, None, |_| cfg, Duration::from_secs(10)).await;
                });
            }
        });

        let mut cfg_a = AcmeConfig::new(format!("https://localhost:{}/dir", fake.port()), &dir, ChallengeStore::new());
        cfg_a.roots = RootsChoice::CustomCaPem(ca.as_bytes().to_vec());
        cfg_a.agree_to_terms = true;
        cfg_a.request_timeout = Duration::from_secs(5);
        cfg_a.challenge = ChallengeType::TlsAlpn01;
        let mut client = AcmeClient::new(cfg_a).await.expect("account");

        let result: Rc<RefCell<Option<Result<crate::client::Issued, Error>>>> = Rc::new(RefCell::new(None));
        let slot = result.clone();
        spawn(async move {
            let r = client.issue(&[NAME]).await;
            *slot.borrow_mut() = Some(r);
        });

        // The probe runs while the challenge is open, and succeeds.
        let thumb = {
            let seen = state.seen.borrow();
            let prot: serde_json::Value = {
                use base64::Engine;
                let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(seen[0].1["protected"].as_str().unwrap()).unwrap();
                serde_json::from_slice(&b).unwrap()
            };
            ec_thumbprint("P-256", prot["jwk"]["x"].as_str().unwrap(), prot["jwk"]["y"].as_str().unwrap())
        };
        let key_auth = key_authorization(TOKEN, &thumb);
        let mut seen_by_probe = false;
        for _ in 0..200 {
            if probe(addr, &key_auth).await {
                seen_by_probe = true;
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        assert!(seen_by_probe, "the challenge was answered during the order");

        let mut waited = 0;
        while result.borrow().is_none() {
            assert!(waited < 1000, "the order did not finish");
            sleep(Duration::from_millis(5)).await;
            waited += 1;
        }
        let r = result.borrow_mut().take().unwrap();
        assert!(matches!(r, Err(Error::Status { status: 404, .. })), "{r:?}");
        assert!(!probe(addr, &key_auth).await, "after the order the challenge is gone");
        let _ = DnsChallenges::new();
        let _ = std::fs::remove_dir_all(&dir);
    });
}
