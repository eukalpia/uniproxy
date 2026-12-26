//! DNS-01 against the scripted CA of `net_tests`: the TXT record is published, the challenge is
//! answered only when the operator says the record is there, and a record that never appears is
//! a deadline, not a wait forever.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use serde_json::json;
use uniproxy_rt::{block_on, sleep, spawn};
use uniproxy_tls::RootsChoice;

use crate::challenge::ChallengeStore;
use crate::client::{AcmeClient, AcmeConfig, ChallengeType};
use crate::dns01::{DnsChallenges, txt_value};
use crate::error::Error;
use crate::jws::{ec_thumbprint, key_authorization};
use crate::net_tests::{Script, account_created, acme_ca, raw, state_dir};

/// The token of the scripted DNS-01 challenge.
const TOKEN: &str = "tok-dns";

/// The POSTs of an order for `a.example.com` answered with DNS-01: the authorization is pending
/// until the challenge is answered, then valid. The certificate download is refused at the end.
pub(crate) fn dns_script() -> Vec<Vec<u8>> {
    dns_script_for("a.example.com")
}

pub(crate) fn dns_script_for(name: &str) -> Vec<Vec<u8>> {
    let order_new = json!({ "status": "pending", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize" });
    let authz_pending = json!({
        "status": "pending",
        "identifier": { "type": "dns", "value": name },
        "challenges": [{ "type": "dns-01", "url": "BASE/chall/1", "token": TOKEN, "status": "pending" }],
    });
    let challenge_done = json!({ "type": "dns-01", "url": "BASE/chall/1", "token": TOKEN, "status": "processing" });
    let authz_valid = json!({ "status": "valid", "identifier": { "type": "dns", "value": name }, "challenges": [] });
    let order_ready = json!({ "status": "ready", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize" });
    let processing = json!({ "status": "processing", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize" });
    let order_valid = json!({ "status": "valid", "authorizations": ["BASE/authz/1"], "finalize": "BASE/order/1/finalize", "certificate": "BASE/cert/1" });
    let ok = |body: &serde_json::Value| raw("200 OK", &[("Replay-Nonce", "n")], body.to_string().as_bytes());
    vec![
        account_created(),
        raw("201 Created", &[("Location", "BASE/order/1"), ("Replay-Nonce", "n")], order_new.to_string().as_bytes()),
        ok(&authz_pending),
        ok(&challenge_done),
        ok(&authz_valid),
        ok(&order_ready),
        ok(&processing),
        ok(&order_valid),
        raw("404 Not Found", &[("Replay-Nonce", "n")], b""),
    ]
}

fn dns_config(dir: &std::path::Path, ca: &str, addr: std::net::SocketAddr, dns: &DnsChallenges) -> AcmeConfig {
    let mut cfg = AcmeConfig::new(format!("https://localhost:{}/dir", addr.port()), dir, ChallengeStore::new());
    cfg.roots = RootsChoice::CustomCaPem(ca.as_bytes().to_vec());
    cfg.agree_to_terms = true;
    cfg.request_timeout = Duration::from_secs(5);
    cfg.challenge = ChallengeType::Dns01;
    cfg.dns = dns.clone();
    cfg
}

/// The thumbprint of the account, from the JWK in the first request (the account key is
/// created by the client, so the test reads it back from what it sent).
fn thumbprint_of_first_request(state: &Script) -> String {
    let seen = state.seen.borrow();
    let prot_b64 = seen[0].1["protected"].as_str().unwrap();
    let prot: serde_json::Value = serde_json::from_slice(&base64_url_decode(prot_b64)).unwrap();
    let jwk = &prot["jwk"];
    ec_thumbprint("P-256", jwk["x"].as_str().unwrap(), jwk["y"].as_str().unwrap())
}

fn base64_url_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).unwrap()
}

#[test]
fn the_challenge_waits_for_the_operator_and_the_record_is_removed_afterwards() {
    block_on(async {
        let (addr, ca, state) = acme_ca(dns_script());
        let dir = state_dir("dns-cli");
        let dns = DnsChallenges::new();
        let mut cfg = dns_config(&dir, &ca, addr, &dns);
        cfg.dns_cli = true;
        let mut client = AcmeClient::new(cfg).await.expect("account");
        let result: Rc<RefCell<Option<Result<crate::client::Issued, Error>>>> = Rc::new(RefCell::new(None));
        let slot = result.clone();
        spawn(async move {
            let r = client.issue(&["*.a.example.com"]).await;
            *slot.borrow_mut() = Some(r);
        });

        // The record is published and nothing is answered yet.
        let mut waited = 0;
        while dns.entries().is_empty() {
            assert!(waited < 500, "no record was published");
            sleep(Duration::from_millis(5)).await;
            waited += 1;
        }
        let entry = dns.entries().remove(0);
        assert_eq!(entry.record, "_acme-challenge.a.example.com");
        let expected = txt_value(&key_authorization(TOKEN, &thumbprint_of_first_request(&state)));
        assert_eq!(entry.value, expected, "the TXT value is the digest of the key authorization");
        for _ in 0..20 {
            sleep(Duration::from_millis(5)).await;
        }
        assert!(!state.seen.borrow().iter().any(|(p, _)| p == "/chall/1"), "the challenge is not answered before ready");
        assert!(result.borrow().is_none(), "the order waits");

        assert!(dns.set_ready("a.example.com"));
        let mut waited = 0;
        while result.borrow().is_none() {
            assert!(waited < 1000, "the order did not finish");
            sleep(Duration::from_millis(5)).await;
            waited += 1;
        }
        let r = result.borrow_mut().take().unwrap();
        assert!(matches!(r, Err(Error::Status { status: 404, .. })), "{r:?}");
        assert!(state.seen.borrow().iter().any(|(p, _)| p == "/chall/1"), "answered after ready");
        assert!(dns.entries().is_empty(), "the record is withdrawn when the order is over");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn a_record_that_never_becomes_ready_is_refused_after_dns_timeout() {
    block_on(async {
        let (addr, ca, _state) = acme_ca(dns_script());
        let dir = state_dir("dns-deadline");
        let dns = DnsChallenges::new();
        let mut cfg = dns_config(&dir, &ca, addr, &dns);
        cfg.dns_cli = true;
        cfg.dns_timeout = Duration::from_millis(300);
        let mut client = AcmeClient::new(cfg).await.expect("account");
        let started = Instant::now();
        let err = client.issue(&["a.example.com"]).await.expect_err("no readiness, no certificate");
        assert!(matches!(&err, Error::Failed(m) if m.contains("not marked ready")), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(dns.entries().is_empty(), "nothing is left published");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn the_delay_is_waited_before_the_challenge_is_answered() {
    block_on(async {
        let (addr, ca, state) = acme_ca(dns_script());
        let dir = state_dir("dns-delay");
        let dns = DnsChallenges::new();
        let mut cfg = dns_config(&dir, &ca, addr, &dns);
        cfg.dns_delay = Some(Duration::from_millis(250));
        let mut client = AcmeClient::new(cfg).await.expect("account");
        let started = Instant::now();
        let _ = client.issue(&["a.example.com"]).await.expect_err("the certificate download is refused");
        assert!(started.elapsed() >= Duration::from_millis(250));
        assert!(state.seen.borrow().iter().any(|(p, _)| p == "/chall/1"));
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn a_wildcard_needs_dns01_and_is_accepted_with_it() {
    block_on(async {
        let (addr, ca, _state) = acme_ca(vec![account_created()]);
        let dir = state_dir("dns-wild");
        let mut http = AcmeConfig::new(format!("https://localhost:{}/dir", addr.port()), &dir, ChallengeStore::new());
        http.roots = RootsChoice::CustomCaPem(ca.as_bytes().to_vec());
        http.agree_to_terms = true;
        let mut client = AcmeClient::new(http).await.expect("account");
        let err = client.issue(&["*.a.example.com"]).await.expect_err("refused without dns-01");
        assert!(matches!(err, Error::Config(_)), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// A certificate for a name and its wildcard: two authorizations for the same identifier, each
/// with its own TXT record at the same name.
pub(crate) fn wildcard_pair_script() -> Vec<Vec<u8>> {
    let order_new = json!({ "status": "pending", "authorizations": ["BASE/authz/1", "BASE/authz/2"], "finalize": "BASE/order/1/finalize" });
    let authz = |n: u32, token: &str| {
        json!({
            "status": "pending",
            "identifier": { "type": "dns", "value": "a.example.com" },
            "wildcard": n == 2,
            "challenges": [{ "type": "dns-01", "url": format!("BASE/chall/{n}"), "token": token, "status": "pending" }],
        })
    };
    let ok = |body: &serde_json::Value| raw("200 OK", &[("Replay-Nonce", "n")], body.to_string().as_bytes());
    let valid = json!({ "status": "valid", "identifier": { "type": "dns", "value": "a.example.com" }, "challenges": [] });
    let order_ready = json!({ "status": "ready", "authorizations": ["BASE/authz/1", "BASE/authz/2"], "finalize": "BASE/order/1/finalize" });
    let processing = json!({ "status": "processing", "authorizations": ["BASE/authz/1", "BASE/authz/2"], "finalize": "BASE/order/1/finalize" });
    let order_valid = json!({ "status": "valid", "authorizations": ["BASE/authz/1", "BASE/authz/2"], "finalize": "BASE/order/1/finalize", "certificate": "BASE/cert/1" });
    let chall = json!({ "status": "processing" });
    vec![
        account_created(),
        raw("201 Created", &[("Location", "BASE/order/1"), ("Replay-Nonce", "n")], order_new.to_string().as_bytes()),
        ok(&authz(1, "tok-a")),
        ok(&authz(2, "tok-b")),
        ok(&chall),
        ok(&chall),
        ok(&valid),
        ok(&valid),
        ok(&order_ready),
        ok(&processing),
        ok(&order_valid),
        raw("404 Not Found", &[("Replay-Nonce", "n")], b""),
    ]
}

#[test]
fn a_name_and_its_wildcard_publish_two_records_and_both_must_be_ready() {
    block_on(async {
        let (addr, ca, state) = acme_ca(wildcard_pair_script());
        let dir = state_dir("dns-pair");
        let dns = DnsChallenges::new();
        let mut cfg = dns_config(&dir, &ca, addr, &dns);
        cfg.dns_cli = true;
        let mut client = AcmeClient::new(cfg).await.expect("account");
        let result: Rc<RefCell<Option<Result<crate::client::Issued, Error>>>> = Rc::new(RefCell::new(None));
        let slot = result.clone();
        spawn(async move {
            let r = client.issue(&["a.example.com", "*.a.example.com"]).await;
            *slot.borrow_mut() = Some(r);
        });
        let mut waited = 0;
        while dns.entries().len() < 2 {
            assert!(waited < 500, "two records were not published");
            sleep(Duration::from_millis(5)).await;
            waited += 1;
        }
        let e = dns.entries();
        assert_eq!(e[0].record, e[1].record, "both at the same name");
        assert_ne!(e[0].value, e[1].value, "with different values");
        assert!(dns.set_ready("a.example.com"));
        let mut waited = 0;
        while result.borrow().is_none() {
            assert!(waited < 1000, "the order did not finish");
            sleep(Duration::from_millis(5)).await;
            waited += 1;
        }
        let r = result.borrow_mut().take().unwrap();
        assert!(matches!(r, Err(Error::Status { status: 404, .. })), "{r:?}");
        let answered = state.seen.borrow().iter().filter(|(p, _)| p.starts_with("/chall/")).count();
        assert_eq!(answered, 2, "both challenges were answered after the operator's signal");
        assert!(dns.entries().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Waits until `is_so`.
async fn until(what: &str, is_so: impl Fn() -> bool) {
    for _ in 0..1000 {
        if is_so() {
            return;
        }
        sleep(Duration::from_millis(5)).await;
    }
    panic!("{what} does not come");
}

/// Several sections order at once, and the records of all of them are in one store: the end of one order takes away
/// its own record only, and what the operator says of one certificate is not said of the others.
#[test]
fn orders_at_the_same_time_keep_their_own_records() {
    block_on(async {
        let control = crate::control::Control::new(
            ["first.pem", "second.pem"]
                .map(|name| crate::control::CertRow { name: name.into(), section: name.into(), running: true, expires: None, scheduled: None, dns01: true })
                .into(),
        );
        let dns = control.dns();
        let mut orders = Vec::new();
        for (name, domain) in [("first.pem", "a.example.com"), ("second.pem", "*.a.example.com")] {
            let (addr, ca, state) = acme_ca(dns_script());
            let dir = state_dir(&format!("dns-two-{name}"));
            let mut cfg = dns_config(&dir, &ca, addr, &dns);
            cfg.dns_cli = true;
            let mut client = AcmeClient::new(cfg).await.expect("account");
            let ended = Rc::new(std::cell::Cell::new(false));
            let tells = ended.clone();
            spawn(async move {
                let _ = client.issue_named(name, &[domain]).await;
                tells.set(true);
            });
            orders.push((state, ended, dir));
        }
        until("two records", || dns.entries().len() == 2).await;
        assert_eq!(control.challenge_ready("first.pem", "a.example.com"), Ok(0), "nothing more is awaited for this one");
        until("the end of the first", || orders[0].1.get()).await;
        let left = dns.entries();
        assert_eq!(left.len(), 1, "the record of the other one stays: {left:?}");
        assert!(!left[0].ready);
        // It waits on: longer than it takes to look at the store again.
        sleep(Duration::from_millis(1200)).await;
        let answered = |state: &Script| state.seen.borrow().iter().any(|(path, _)| path == "/chall/1");
        assert!(answered(&orders[0].0) && !answered(&orders[1].0));
        assert!(control.challenge_ready("first.pem", "*.a.example.com").is_err(), "it is not the record of this one");
        // (This CA does not say that its authorization is for a wildcard.)
        assert_eq!(control.challenge_ready("second.pem", "*.a.example.com"), Ok(0));
        until("the end of the second", || orders[1].1.get()).await;
        assert!(answered(&orders[1].0) && dns.entries().is_empty());
        orders.iter().for_each(|(_, _, dir)| drop(std::fs::remove_dir_all(dir)));
    });
}

#[test]
fn the_delay_is_not_counted_against_the_order_deadline() {
    block_on(async {
        let (addr, ca, _state) = acme_ca(dns_script());
        let dir = state_dir("dns-long-delay");
        let dns = DnsChallenges::new();
        let mut cfg = dns_config(&dir, &ca, addr, &dns);
        cfg.order_deadline = Duration::from_millis(100);
        cfg.dns_delay = Some(Duration::from_millis(400));
        let mut client = AcmeClient::new(cfg).await.expect("account");
        // Longer than the order's deadline: the order still gets its full time after the wait.
        let err = client.issue(&["a.example.com"]).await.expect_err("the certificate download is refused");
        assert!(matches!(err, Error::Status { status: 404, .. }), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// A lookup that sees the record only from its `from`-th call on, and counts the calls.
struct Resolvers {
    dns: DnsChallenges,
    from: u32,
    calls: std::cell::Cell<u32>,
}

impl crate::txt::TxtLookup for Resolvers {
    fn lookup(&self, _name: &str) -> crate::txt::LookupFuture {
        let n = self.calls.get() + 1;
        self.calls.set(n);
        let value = if n >= self.from { self.dns.entries().first().map(|e| e.value.as_bytes().to_vec()) } else { None };
        Box::pin(async move { Ok(value.into_iter().collect()) })
    }
}

#[test]
fn dns_check_waits_until_the_resolvers_have_the_record_and_then_the_challenge_is_answered() {
    block_on(async {
        let (addr, ca, state) = acme_ca(dns_script());
        let dir = state_dir("dns-check");
        let dns = DnsChallenges::new();
        let resolvers = Rc::new(Resolvers { dns: dns.clone(), from: 3, calls: std::cell::Cell::new(0) });
        let mut cfg = dns_config(&dir, &ca, addr, &dns);
        cfg.dns_check = true;
        cfg.txt = Some(crate::txt::TxtSource(Rc::new(ResolversRef(resolvers.clone()))));
        let mut client = AcmeClient::new(cfg).await.expect("account");
        let result: Rc<RefCell<Option<Result<crate::client::Issued, Error>>>> = Rc::new(RefCell::new(None));
        let slot = result.clone();
        spawn(async move {
            let r = client.issue(&["*.a.example.com"]).await;
            *slot.borrow_mut() = Some(r);
        });
        let mut waited = 0;
        while result.borrow().is_none() {
            assert!(waited < 2000, "the order did not finish");
            sleep(Duration::from_millis(5)).await;
            waited += 1;
        }
        assert!(resolvers.calls.get() >= 3, "the lookup was asked until the record was there: {}", resolvers.calls.get());
        assert!(state.seen.borrow().iter().any(|(p, _)| p == "/chall/1"), "the challenge is answered after the check");
    });
}

/// `TxtSource` holds the lookup in an `Rc` of its own; this forwards to the one the test keeps.
struct ResolversRef(Rc<Resolvers>);

impl crate::txt::TxtLookup for ResolversRef {
    fn lookup(&self, name: &str) -> crate::txt::LookupFuture {
        self.0.lookup(name)
    }
}

#[test]
fn dns_check_gives_up_at_the_timeout_and_the_order_fails() {
    block_on(async {
        let (addr, ca, _state) = acme_ca(dns_script());
        let dir = state_dir("dns-check-timeout");
        let dns = DnsChallenges::new();
        let resolvers = Rc::new(Resolvers { dns: dns.clone(), from: u32::MAX, calls: std::cell::Cell::new(0) });
        let mut cfg = dns_config(&dir, &ca, addr, &dns);
        cfg.dns_check = true;
        cfg.dns_timeout = Duration::from_millis(500);
        cfg.txt = Some(crate::txt::TxtSource(Rc::new(ResolversRef(resolvers.clone()))));
        let mut client = AcmeClient::new(cfg).await.expect("account");
        let result: Rc<RefCell<Option<Result<crate::client::Issued, Error>>>> = Rc::new(RefCell::new(None));
        let slot = result.clone();
        spawn(async move {
            let r = client.issue(&["*.a.example.com"]).await;
            *slot.borrow_mut() = Some(r);
        });
        let mut waited = 0;
        while result.borrow().is_none() {
            assert!(waited < 2000, "the order did not end");
            sleep(Duration::from_millis(5)).await;
            waited += 1;
        }
        let r = result.borrow_mut().take().unwrap();
        assert!(matches!(&r, Err(Error::Failed(m)) if m.contains("not seen at the resolvers")), "{r:?}");
        assert!(resolvers.calls.get() >= 1);
    });
}
