//! Account and order tests against the same scripted CA as `net_tests`: external account binding,
//! the profile of an order, the curve of the certificate key, and the account key file.

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use uniproxy_rt::block_on;
use uniproxy_tls::RootsChoice;
use x509_parser::prelude::FromDer;

use crate::account;
use crate::challenge::ChallengeStore;
use crate::client::{AcmeClient, AcmeConfig};
use crate::eab::{Eab, MacAlg};
use crate::error::Error;
use crate::net_tests::{Script, account_created, acme_ca, problem, raw, state_dir};

/// Creates the account against the mock CA, with `eab` as the external account binding.
async fn new_client_with_eab(addr: SocketAddr, ca: &str, dir: &std::path::Path, eab: Option<Eab>) -> Result<AcmeClient, Error> {
    let mut cfg = AcmeConfig::new(format!("https://localhost:{}/dir", addr.port()), dir, ChallengeStore::new());
    cfg.roots = RootsChoice::CustomCaPem(ca.as_bytes().to_vec());
    cfg.agree_to_terms = true;
    cfg.request_timeout = Duration::from_secs(5);
    cfg.eab = eab;
    AcmeClient::new(cfg).await
}

/// Decodes one part of a JWS (`protected` or `payload`) into JSON.
pub(crate) fn part(jws: &Value, name: &str) -> Value {
    let bytes = URL_SAFE_NO_PAD.decode(jws[name].as_str().expect("JWS part")).expect("base64url");
    serde_json::from_slice(&bytes).expect("JSON part")
}

#[test]
fn account_creation_carries_a_binding_the_ca_can_check() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![account_created()]);
        let mac_key = [0x42u8; 32];
        let eab = Eab::new("kid-7", &mac_key, MacAlg::Hs256).unwrap();
        let dir = state_dir("eab");
        let client = new_client_with_eab(addr, &ca, &dir, Some(eab)).await.expect("account created");
        assert_eq!(client.account_url(), Some("https://localhost/acct/7"));

        let bodies = state.acct_bodies.borrow();
        assert_eq!(bodies.len(), 1);
        let outer = &bodies[0];
        let outer_prot = part(outer, "protected");
        let outer_payload = part(outer, "payload");
        let binding = &outer_payload["externalAccountBinding"];
        assert!(binding.is_object(), "newAccount has no externalAccountBinding: {outer_payload}");

        // The binding is an HMAC over its own protected header and payload, with the CA's key.
        let prot = part(binding, "protected");
        assert_eq!(prot["alg"], "HS256");
        assert_eq!(prot["kid"], "kid-7");
        assert_eq!(prot["url"], format!("https://localhost:{}/acct", addr.port()), "EAB names the newAccount URL");
        let inner_payload = part(binding, "payload");
        assert_eq!(inner_payload["kty"], "EC");
        assert_eq!(inner_payload["crv"], "P-256");
        assert_eq!(inner_payload["x"], outer_prot["jwk"]["x"], "binding is over the account key");
        assert_eq!(inner_payload["y"], outer_prot["jwk"]["y"]);
        let signing_input = format!("{}.{}", binding["protected"].as_str().unwrap(), binding["payload"].as_str().unwrap());
        let sig = URL_SAFE_NO_PAD.decode(binding["signature"].as_str().unwrap()).unwrap();
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &mac_key);
        assert!(ring::hmac::verify(&key, signing_input.as_bytes(), &sig).is_ok(), "MAC does not verify");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn binding_uses_the_chosen_mac_algorithm() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![account_created()]);
        let mac_key = [0x17u8; 64];
        let eab = Eab::new("kid-512", &mac_key, MacAlg::Hs512).unwrap();
        let dir = state_dir("eab512");
        new_client_with_eab(addr, &ca, &dir, Some(eab)).await.expect("account created");
        let bodies = state.acct_bodies.borrow();
        let binding = part(&bodies[0], "payload")["externalAccountBinding"].clone();
        assert_eq!(part(&binding, "protected")["alg"], "HS512");
        let signing_input = format!("{}.{}", binding["protected"].as_str().unwrap(), binding["payload"].as_str().unwrap());
        let sig = URL_SAFE_NO_PAD.decode(binding["signature"].as_str().unwrap()).unwrap();
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA512, &mac_key);
        assert!(ring::hmac::verify(&key, signing_input.as_bytes(), &sig).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn no_binding_without_eab_configured() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![account_created()]);
        let dir = state_dir("noeab");
        new_client_with_eab(addr, &ca, &dir, None).await.expect("account created");
        let bodies = state.acct_bodies.borrow();
        assert!(part(&bodies[0], "payload").get("externalAccountBinding").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn a_ca_that_refuses_the_binding_fails_the_account() {
    block_on(async {
        let (addr, ca, _state) = acme_ca(vec![raw(
            "401 Unauthorized",
            &[("Replay-Nonce", "n")],
            &problem("externalAccountRequired"),
        )]);
        let dir = state_dir("eabrefused");
        let eab = Eab::new("wrong-kid", &[1u8; 32], MacAlg::Hs256).unwrap();
        let err = new_client_with_eab(addr, &ca, &dir, Some(eab)).await.err().expect("refused");
        assert!(matches!(&err, Error::Problem(p) if p.kind.ends_with("externalAccountRequired")), "{err:?}");
        assert!(account::load_meta(&dir).unwrap().is_none(), "no account recorded after a refusal");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Creates the account with `adjust` applied to the configuration.
pub(crate) async fn new_client_cfg(addr: SocketAddr, ca: &str, dir: &std::path::Path, adjust: impl FnOnce(&mut AcmeConfig)) -> Result<AcmeClient, Error> {
    let mut cfg = AcmeConfig::new(format!("https://localhost:{}/dir", addr.port()), dir, ChallengeStore::new());
    cfg.roots = RootsChoice::CustomCaPem(ca.as_bytes().to_vec());
    cfg.agree_to_terms = true;
    cfg.request_timeout = Duration::from_secs(5);
    adjust(&mut cfg);
    AcmeClient::new(cfg).await
}

/// The POSTs of a successful order for one name, with `status` as the first authorization's
/// state. The authorization is already valid, so no challenge is answered.
pub(crate) fn order_script(certificate_request_fails_after_finalize: bool) -> Vec<Vec<u8>> {
    let order_new = json!({
        "status": "pending",
        "authorizations": ["BASE/authz/1"],
        "finalize": "BASE/order/1/finalize",
    });
    let authz = json!({
        "status": "valid",
        "identifier": { "type": "dns", "value": "a.example.com" },
        "challenges": [],
    });
    let order_ready = json!({ "status": "ready", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize" });
    let processing = json!({ "status": "processing", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize" });
    let order_valid = json!({ "status": "valid", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize", "certificate": "BASE/cert/1" });
    let mut out = vec![
        account_created(),
        raw("201 Created", &[("Location", "BASE/order/1"), ("Replay-Nonce", "n")], order_new.to_string().as_bytes()),
        raw("200 OK", &[("Replay-Nonce", "n")], authz.to_string().as_bytes()),
        raw("200 OK", &[("Replay-Nonce", "n")], order_ready.to_string().as_bytes()),
        raw("200 OK", &[("Replay-Nonce", "n")], processing.to_string().as_bytes()),
        raw("200 OK", &[("Replay-Nonce", "n")], order_valid.to_string().as_bytes()),
    ];
    if certificate_request_fails_after_finalize {
        out.push(raw("404 Not Found", &[("Replay-Nonce", "n")], b""));
    }
    out
}

#[test]
fn profile_is_sent_in_the_new_order() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![
            account_created(),
            raw("400 Bad Request", &[("Replay-Nonce", "n")], &problem("rejectedIdentifier")),
        ]);
        let dir = state_dir("profile");
        let mut client = new_client_cfg(addr, &ca, &dir, |c| c.profile = Some("shortlived".into())).await.expect("account");
        let err = client.issue(&["a.example.com"]).await.expect_err("the CA refuses the order");
        assert!(matches!(&err, Error::Problem(p) if p.kind.ends_with("rejectedIdentifier")), "{err:?}");
        let seen = state.seen.borrow();
        let (path, jws) = &seen[1];
        assert_eq!(path, "/order");
        let payload = part(jws, "payload");
        assert_eq!(payload["profile"], "shortlived");
        assert_eq!(payload["identifiers"][0]["value"], "a.example.com");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn no_profile_field_without_a_profile() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![
            account_created(),
            raw("400 Bad Request", &[("Replay-Nonce", "n")], &problem("rejectedIdentifier")),
        ]);
        let dir = state_dir("noprofile");
        let mut client = new_client_cfg(addr, &ca, &dir, |_| {}).await.expect("account");
        let _ = client.issue(&["a.example.com"]).await;
        let seen = state.seen.borrow();
        assert!(part(&seen[1].1, "payload").get("profile").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// The curve of the key in the CSR that the client sent with `finalize`.
fn csr_public_point_len(state: &Script) -> usize {
    let seen = state.seen.borrow();
    let (_, fin) = seen.iter().find(|(p, _)| p == "/order/1/finalize").expect("finalize was sent");
    let csr_der = URL_SAFE_NO_PAD.decode(part(fin, "payload")["csr"].as_str().unwrap()).unwrap();
    let (_, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(&csr_der).expect("CSR");
    csr.certification_request_info.subject_pki.subject_public_key.data.len()
}

#[test]
fn the_certificate_key_is_p384_when_asked() {
    block_on(async {
        let (addr, ca, state) = acme_ca(order_script(true));
        let dir = state_dir("p384");
        let mut client = new_client_cfg(addr, &ca, &dir, |c| c.key_curve = crate::client::KeyCurve::P384).await.expect("account");
        let err = client.issue(&["a.example.com"]).await.expect_err("the certificate download is refused");
        assert!(matches!(err, Error::Status { status: 404, .. }), "{err:?}");
        assert_eq!(csr_public_point_len(&state), 1 + 48 + 48, "uncompressed P-384 point");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn the_certificate_key_is_p256_by_default() {
    block_on(async {
        let (addr, ca, state) = acme_ca(order_script(true));
        let dir = state_dir("p256");
        let mut client = new_client_cfg(addr, &ca, &dir, |_| {}).await.expect("account");
        let _ = client.issue(&["a.example.com"]).await.expect_err("the certificate download is refused");
        assert_eq!(csr_public_point_len(&state), 1 + 32 + 32, "uncompressed P-256 point");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn account_key_file_is_created_at_its_path_and_reused() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![account_created()]);
        let dir = state_dir("keyfile");
        let key_path = dir.join("elsewhere").join("account.pem");
        std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
        let _ = new_client_cfg(addr, &ca, &dir, |c| c.account_key = Some(key_path.clone())).await.expect("account");
        assert!(key_path.exists(), "the key is written where it was asked");
        assert!(!dir.join(account::KEY_FILE).exists(), "and not in the state directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let first = account::load_key_at(&key_path).unwrap().expect("key").thumbprint();
        // Same key file, same account: no new account is requested.
        let again = new_client_cfg(addr, &ca, &dir, |c| c.account_key = Some(key_path.clone())).await.expect("reused");
        assert!(again.account_url().is_some());
        assert_eq!(state.acct_bodies.borrow().len(), 1, "one account creation in all");
        assert_eq!(account::load_key_at(&key_path).unwrap().expect("key").thumbprint(), first);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn eab_files_are_needed_only_to_create_the_account() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![account_created()]);
        let dir = state_dir("eab-files");
        let files_dir = dir.join("files");
        std::fs::create_dir_all(&files_dir).unwrap();
        let kid = files_dir.join("kid");
        let mac = files_dir.join("mac");
        std::fs::write(&kid, b"kid-9\n").unwrap();
        std::fs::write(&mac, b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n").unwrap();
        let files = crate::eab::EabFiles { key_id_file: kid.clone(), mac_key_file: mac.clone(), alg: MacAlg::Hs256 };
        let _ = new_client_cfg(addr, &ca, &dir, |c| c.eab_files = Some(files.clone())).await.expect("account created");
        assert!(part(&state.acct_bodies.borrow()[0], "payload").get("externalAccountBinding").is_some());

        // The account exists and the files are gone: the next client works without them.
        std::fs::remove_file(&kid).unwrap();
        std::fs::remove_file(&mac).unwrap();
        let again = new_client_cfg(addr, &ca, &dir, |c| c.eab_files = Some(files.clone())).await;
        assert!(again.is_ok(), "an existing account needs no binding: {:?}", again.err());
        assert_eq!(state.acct_bodies.borrow().len(), 1, "no second account");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn a_missing_eab_file_is_an_error_only_when_an_account_is_created() {
    block_on(async {
        let (addr, ca, state) = acme_ca(vec![account_created()]);
        let dir = state_dir("eab-missing");
        let files = crate::eab::EabFiles {
            key_id_file: dir.join("no-such-kid"),
            mac_key_file: dir.join("no-such-mac"),
            alg: MacAlg::Hs256,
        };
        let err = new_client_cfg(addr, &ca, &dir, |c| c.eab_files = Some(files.clone())).await.err().expect("no account, no binding");
        assert!(matches!(&err, Error::Config(m) if m.contains("no-such-kid")), "{err:?}");
        assert!(state.seen.borrow().is_empty(), "nothing was sent to the CA");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn an_authorization_for_a_name_we_did_not_ask_for_is_refused() {
    block_on(async {
        let (addr, ca, _state) = acme_ca(vec![
            account_created(),
            raw("201 Created", &[("Location", "BASE/order/1"), ("Replay-Nonce", "n")], json!({
                "status": "pending", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize"
            }).to_string().as_bytes()),
            raw("200 OK", &[("Replay-Nonce", "n")], json!({
                "status": "pending",
                "identifier": { "type": "dns", "value": "evil.example.net" },
                "challenges": [{ "type": "http-01", "url": "BASE/chall/1", "token": "t", "status": "pending" }],
            }).to_string().as_bytes()),
        ]);
        let dir = state_dir("wrong-name");
        let mut client = new_client_cfg(addr, &ca, &dir, |_| {}).await.expect("account");
        let err = client.issue(&["a.example.com"]).await.expect_err("not ours");
        assert!(matches!(&err, Error::Protocol(m) if m.contains("not asked for")), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    });
}
