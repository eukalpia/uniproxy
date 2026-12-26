//! Providers of DNS-01 against fake servers: an API like that of Cloudflare, a name server that takes updates, an
//! acme-dns and a webhook. The records that an order needs come, are waited for, and go; those of others stay.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use serde_json::{Value, json};
use uniproxy_rt::{block_on, sleep, spawn};
use uniproxy_tls::RootsChoice;

use crate::challenge::ChallengeStore;
use crate::client::{AcmeClient, AcmeConfig, ChallengeType, Request};
use crate::dns_net::{DnsNet, Record, parse};
use crate::error::Error;
use crate::fake_dns::{FakeDns, State};
use crate::leftovers;
use crate::net_dns_tests::{dns_script, dns_script_for, wildcard_pair_script};
use crate::net_tests::{Req, Script, acme_ca, raw, serve, state_dir};
use crate::provider::{Accounts, Hidden, HookAuth, Provider, ProviderConfig, TsigSecret};
use crate::tsig::{Tsig, TsigAlg};

const TOKEN: &str = "cf-token-that-nobody-may-see";
const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
const OTHERS: &str = "v=spf1 -all";

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

fn zones(zones: &[&'static str]) -> State {
    State { zones: zones.to_vec(), ..State::default() }
}

/// An API like that of Cloudflare, whose records are seen in a [`FakeDns`].
struct Cloudflare {
    /// By name: the id.
    zones: BTreeMap<&'static str, String>,
    /// By id: the name and the value.
    records: RefCell<BTreeMap<String, (String, String)>>,
    dns: Arc<Mutex<State>>,
    /// Sent instead of an answer, in order.
    instead: RefCell<VecDeque<Vec<u8>>>,
    /// Requests as `METHOD target`, in order.
    seen: RefCell<Vec<String>>,
    next: Cell<u32>,
    /// It says that a record is written, and does nothing.
    lies: Cell<bool>,
}

impl Cloudflare {
    fn new(zones: &[&'static str], dns: &FakeDns) -> Rc<Cloudflare> {
        Rc::new(Cloudflare {
            zones: zones.iter().enumerate().map(|(i, z)| (*z, format!("{i:032x}"))).collect(),
            records: RefCell::default(),
            dns: dns.shared(),
            instead: RefCell::default(),
            seen: RefCell::default(),
            next: Cell::new(1000),
            lies: Cell::default(),
        })
    }

    fn put(&self, name: &str, value: &str) -> String {
        let id = format!("{:032x}", self.next.replace(self.next.get() + 1));
        self.records.borrow_mut().insert(id.clone(), (name.into(), value.into()));
        self.dns.lock().unwrap().txt.entry(name.into()).or_default().push(value.into());
        id
    }

    fn values(&self) -> Vec<String> {
        self.records.borrow().values().map(|(_, v)| v.clone()).collect()
    }

    fn answer(&self, req: &Req) -> Vec<u8> {
        self.seen.borrow_mut().push(format!("{} {}", req.method, req.target));
        if req.header("authorization") != Some(&format!("Bearer {TOKEN}")) {
            return raw("403 Forbidden", &[], br#"{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}"#);
        }
        if let Some(instead) = self.instead.borrow_mut().pop_front() {
            return instead;
        }
        let ok = |result: Value| raw("200 OK", &[], json!({ "success": true, "errors": [], "result": result }).to_string().as_bytes());
        let (path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));
        let param = |key: &str| query.split('&').find_map(|p| p.strip_prefix(&format!("{key}="))).unwrap_or_default().to_owned();
        let parts: Vec<&str> = path.trim_start_matches("/v4/").split('/').collect();
        match (req.method.as_str(), &parts[..]) {
            ("GET", ["zones"]) => ok(self.zones.get(param("name").as_str()).map_or(json!([]), |id| json!([{ "id": id, "name": param("name"), "status": "active" }]))),
            ("GET", ["zones", _, "dns_records"]) => {
                // It gives more than was asked for: whoever wants to remove one has to look himself.
                let all = self.records.borrow();
                ok(all.iter().map(|(id, (name, value))| json!({ "id": id, "type": "TXT", "name": name, "content": format!("\"{value}\"") })).collect())
            }
            ("POST", ["zones", zone, "dns_records"]) => {
                assert!(self.zones.values().any(|id| id == zone));
                let v: Value = serde_json::from_slice(&req.body).unwrap();
                let (name, value) = (v["name"].as_str().unwrap(), v["content"].as_str().unwrap().trim_matches('"'));
                if self.records.borrow().values().any(|r| r == &(name.to_owned(), value.to_owned())) {
                    return raw("400 Bad Request", &[], br#"{"success":false,"errors":[{"code":81058,"message":"An identical record already exists."}]}"#);
                }
                let id = if self.lies.get() { "0".repeat(32) } else { self.put(name, value) };
                ok(json!({ "id": id }))
            }
            ("DELETE", ["zones", _, "dns_records", id]) => match self.records.borrow_mut().remove(*id) {
                Some((name, value)) => {
                    self.dns.lock().unwrap().txt.get_mut(&name).unwrap().retain(|v| *v != value);
                    ok(json!({ "id": id }))
                }
                None => raw("404 Not Found", &[], br#"{"success":false,"errors":[{"code":81044,"message":"Record does not exist."}]}"#),
            },
            _ => raw("404 Not Found", &[], b"{}"),
        }
    }

    /// Serves it, and gives the provider for it.
    fn provider(self: &Rc<Self>, net: DnsNet) -> Rc<Provider> {
        let this = self.clone();
        let (addr, ca) = serve(&["localhost"], move |req| this.answer(req));
        let url = format!("https://localhost:{}/v4", addr.port());
        Rc::new(Provider::cloudflare_at("section:default", TOKEN, &url, RootsChoice::CustomCaPem(ca.into_bytes()), net))
    }
}

/// A client of a CA that goes by `script`, whose records `provider` writes.
async fn client(script: Vec<Vec<u8>>, dir: &Path, provider: Rc<Provider>, patience: Duration) -> (AcmeClient, Rc<Script>) {
    let (addr, ca, state) = acme_ca(script);
    let mut cfg = AcmeConfig::new(format!("https://localhost:{}/dir", addr.port()), dir, ChallengeStore::new());
    cfg.roots = RootsChoice::CustomCaPem(ca.into_bytes());
    cfg.agree_to_terms = true;
    cfg.request_timeout = Duration::from_secs(5);
    cfg.challenge = ChallengeType::Dns01;
    cfg.dns_timeout = patience;
    cfg.provider = Some(provider);
    (AcmeClient::new(cfg).await.expect("account"), state)
}

fn notes(dir: &Path) -> usize {
    std::fs::read_dir(dir.join("_dns_records")).map_or(0, |d| d.flatten().count())
}

/// The scripts end with a refused download: the order has gone as far as it has to do with the DNS.
fn went_through(r: Result<crate::client::Issued, Error>) {
    assert!(matches!(r, Err(Error::Status { status: 404, .. })), "{r:?}");
}

#[test]
fn the_record_comes_is_waited_for_and_goes_and_those_of_others_stay() {
    block_on(async {
        const NAME: &str = "_acme-challenge.a.b.example.co.uk";
        // co.uk is a zone as well, as it is in the DNS, and none of ours.
        let dns = FakeDns::start(zones(&["co.uk", "example.co.uk"]));
        let api = Cloudflare::new(&["example.co.uk", "example.com"], &dns);
        api.put(NAME, OTHERS);
        dns.state().slow = 2;
        let dir = state_dir("provider-comes");
        let (mut client, ca) = client(dns_script_for("a.b.example.co.uk"), &dir, api.provider(dns.net()), Duration::from_secs(60)).await;
        let ended = Rc::new(RefCell::new(None));
        let slot = ended.clone();
        spawn(async move {
            let r = client.issue(&["a.b.example.co.uk"]).await;
            *slot.borrow_mut() = Some(r);
        });
        while api.values().len() < 2 {
            sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(notes(&dir), 1, "it is written down while it is there");
        assert!(!ca.seen.borrow().iter().any(|(p, _)| p == "/chall/1"), "the CA is not asked before the servers show it");
        while ended.borrow().is_none() {
            sleep(Duration::from_millis(5)).await;
        }
        went_through(ended.borrow_mut().take().unwrap());
        assert!(dns.state().looks >= 3, "the servers were asked again");
        assert!(ca.seen.borrow().iter().any(|(p, _)| p == "/chall/1"));
        assert_eq!(api.values(), [OTHERS]);
        assert_eq!(notes(&dir), 0);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn a_name_and_its_wildcard_have_two_values_and_the_record_may_be_in_another_zone() {
    block_on(async {
        const ALIAS: &str = "a.proofs.example.net";
        let mut state = zones(&["example.com", "example.net"]);
        state.aliases = [("_acme-challenge.a.example.com", "hop.example.net"), ("hop.example.net", ALIAS)].into();
        let dns = FakeDns::start(state);
        let api = Cloudflare::new(&["example.net"], &dns);
        let most = Rc::new(Cell::new(0));
        let (seen, watched) = (most.clone(), dns.shared());
        spawn(async move {
            loop {
                seen.set(seen.get().max(watched.lock().unwrap().txt.get(ALIAS).map_or(0, Vec::len)));
                sleep(Duration::from_millis(2)).await;
            }
        });
        let dir = state_dir("provider-pair");
        let (mut client, ca) = client(wildcard_pair_script(), &dir, api.provider(dns.net()), Duration::from_secs(60)).await;
        went_through(client.issue(&["a.example.com", "*.a.example.com"]).await);
        assert_eq!(most.get(), 2, "both at the same time");
        assert_eq!(ca.seen.borrow().iter().filter(|(p, _)| p.starts_with("/chall/")).count(), 2);
        assert!(api.values().is_empty() && notes(&dir) == 0);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// A site may have a provider of its own beside the challenge of its section.
#[test]
fn a_provider_of_one_order_proves_it_by_dns_whatever_the_others_do() {
    block_on(async {
        let dns = FakeDns::start(zones(&["example.com"]));
        let api = Cloudflare::new(&["example.com"], &dns);
        let (addr, ca, state) = acme_ca(dns_script());
        let dir = state_dir("provider-own");
        let mut cfg = AcmeConfig::new(format!("https://localhost:{}/dir", addr.port()), &dir, ChallengeStore::new());
        cfg.roots = RootsChoice::CustomCaPem(ca.into_bytes());
        cfg.agree_to_terms = true;
        let mut client = AcmeClient::new(cfg).await.unwrap();
        let wanted = Request { cert: "own".into(), names: vec!["*.a.example.com".into()], provider: Some(api.provider(dns.net())), replaces: None };
        went_through(client.order(wanted).await);
        assert!(state.seen.borrow().iter().any(|(p, _)| p == "/chall/1"));
        let _ = std::fs::remove_dir_all(&dir);
    });
}

fn later(status: &str, after: &str) -> Vec<u8> {
    raw(status, &[("Retry-After", after)], br#"{"success":false,"errors":[{"code":10000,"message":"later"}]}"#)
}

#[test]
fn an_api_that_is_busy_is_asked_again_when_it_says() {
    block_on(async {
        let dns = FakeDns::start(zones(&["example.com"]));
        let api = Cloudflare::new(&["example.com"], &dns);
        let provider = api.provider(dns.net());
        let record = Record { name: "_acme-challenge.example.com".into(), value: "v".repeat(43) };
        *api.instead.borrow_mut() = [later("429 Too Many Requests", "2"), later("503 Service Unavailable", "1")].into();
        let started = Instant::now();
        provider.add("example.com", &record, soon()).await.unwrap();
        assert!(started.elapsed() >= Duration::from_secs(3));
        assert_eq!(api.values(), [record.value.as_str()]);

        // One that wants more time than an order has is left alone at once.
        *api.instead.borrow_mut() = [later("429 Too Many Requests", "1200")].into();
        let (before, started) = (api.seen.borrow().len(), Instant::now());
        let e = provider.remove(&record, soon()).await.unwrap_err().to_string();
        assert!(e.contains("429") && e.contains("1200 s"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(1) && api.seen.borrow().len() == before + 1);

        // The record is written, and the answer is lost: the second attempt finds it there.
        *api.instead.borrow_mut() = VecDeque::new();
        provider.add("example.com", &record, soon()).await.unwrap();
        assert_eq!(api.values().len(), 1);
        provider.remove(&record, soon()).await.unwrap();
        provider.remove(&record, soon()).await.unwrap();
        assert!(api.values().is_empty());
    });
}

/// What an API answers decides over nothing but whether the order goes on.
#[test]
fn an_api_that_lies_leads_nowhere_and_does_not_show_the_token() {
    block_on(async {
        let dns = FakeDns::start(zones(&["example.com"]));
        let api = Cloudflare::new(&["example.com"], &dns);
        let foreign = api.put("_acme-challenge.example.com", OTHERS);
        let provider = api.provider(dns.net());
        let record = Record { name: "_acme-challenge.example.com".into(), value: "v".repeat(43) };
        let zone = |id: &str, name: &str| raw("200 OK", &[], json!({ "success": true, "result": [{ "id": id, "name": name }] }).to_string().as_bytes());
        let echo = format!("no such token: {TOKEN}");
        for (bad, says) in [
            (raw("302 Found", &[("Location", "https://elsewhere.test/")], b""), "302"),
            (zone("../../user/tokens", "example.com"), "id of a zone"),
            (raw("200 OK", &[], b"<html>"), "<html>"),
            (raw("200 OK", &[], br#"{"success": false}"#), "HTTP 200"),
            (raw("200 OK", &[], br#"[]"#), "HTTP 200"),
            (raw("403 Forbidden", &[], json!({ "success": false, "errors": [{ "code": 1, "message": echo }] }).to_string().as_bytes()), "no such token: ***"),
            (raw("400 Bad Request", &[], echo.as_bytes()), "no such token: ***"),
            (b"garbage\r\n\r\n".to_vec(), "protocol"),
            (raw("200 OK", &[], &vec![b' '; 2 << 20]), "larger"),
        ] {
            *api.instead.borrow_mut() = [bad].into();
            let e = provider.add("example.com", &record, soon()).await.unwrap_err().to_string();
            assert!(e.contains(says) && !e.contains(TOKEN), "{says}: {e}");
        }
        // Another zone than the one that was asked for, and no more than that.
        *api.instead.borrow_mut() = [zone(&"a".repeat(32), "example.net"), zone(&"a".repeat(32), "com")].into();
        let e = provider.add("example.com", &record, soon()).await.unwrap_err().to_string();
        assert!(e.contains("sees no zone"), "{e}");
        assert!(!api.seen.borrow().iter().any(|r| r.starts_with("POST")), "nothing was written: {:?}", api.seen.borrow());
        assert_eq!(*api.records.borrow().keys().collect::<Vec<_>>(), [&foreign]);

        // It says that all is done, and nothing is: the servers of the zone are who is believed.
        api.lies.set(true);
        let dir = state_dir("provider-lies");
        let (mut client, ca) = client(dns_script_for("example.com"), &dir, provider, Duration::from_secs(3)).await;
        let started = Instant::now();
        let e = client.issue(&["example.com"]).await.unwrap_err().to_string();
        assert!(e.contains("does not show the TXT record"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(!ca.seen.borrow().iter().any(|(p, _)| p == "/chall/1"), "a failed validation counts for the CA");
        assert_eq!((api.values(), notes(&dir)), (vec![OTHERS.to_owned()], 0));
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn an_api_with_the_certificate_of_somebody_else_does_not_get_the_token() {
    block_on(async {
        let dns = FakeDns::start(zones(&["example.com"]));
        let seen = Rc::new(Cell::new(0));
        let count = seen.clone();
        let (addr, _) = serve(&["localhost"], move |_| {
            count.set(count.get() + 1);
            raw("200 OK", &[], b"{}")
        });
        let (_, other_ca) = serve(&["localhost"], |_| Vec::new());
        let url = format!("https://localhost:{}", addr.port());
        let provider = Provider::cloudflare_at("x", TOKEN, &url, RootsChoice::CustomCaPem(other_ca.into_bytes()), dns.net());
        let record = Record { name: "_acme-challenge.example.com".into(), value: "v".repeat(43) };
        let e = provider.add("example.com", &record, Instant::now() + Duration::from_secs(1)).await.unwrap_err().to_string();
        assert!(e.contains("cloudflare") && seen.get() == 0, "{e}");
    });
}

/// The record stays when the API is out of order at the end; whoever comes next removes it, and only it.
#[test]
fn what_an_order_leaves_behind_is_removed_later_and_what_runs_is_not() {
    block_on(async {
        let dns = FakeDns::start(zones(&["example.com"]));
        let api = Cloudflare::new(&["example.com"], &dns);
        api.put("_acme-challenge.a.example.com", OTHERS);
        let provider = api.provider(dns.net());
        let dir = state_dir("provider-left");
        let record = |c: &str| Record { name: "_acme-challenge.a.example.com".into(), value: c.repeat(43) };

        // An order whose record cannot be removed.
        let noted = leftovers::note(&dir, provider.label(), record("a")).unwrap();
        provider.add("a.example.com", &record("a"), soon()).await.unwrap();
        *api.instead.borrow_mut() = [later("429 Too Many Requests", "9999")].into();
        leftovers::remove(&provider, vec![noted]).await;
        assert_eq!((api.values().len(), notes(&dir)), (2, 1));

        // One that runs, as in the worker before this one during a reload; and one of a provider that is gone.
        let runs = leftovers::note(&dir, provider.label(), record("b")).unwrap();
        provider.add("a.example.com", &record("b"), soon()).await.unwrap();
        drop(leftovers::note(&dir, "site:gone.example.com", record("c")).unwrap());
        std::fs::write(dir.join("_dns_records/garbage.json"), "garbage").unwrap();
        assert_eq!(leftovers::sweep(&dir, &[&provider]).await, 1, "that of nobody");
        assert_eq!(api.values(), [OTHERS.to_owned(), "b".repeat(43)]);
        assert_eq!(notes(&dir), 3);

        // Its process has died.
        drop(runs);
        leftovers::sweep(&dir, &[&provider]).await;
        assert_eq!(api.values(), [OTHERS]);
        assert_eq!(notes(&dir), 2);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

fn rfc2136(server: std::net::SocketAddr, secret: &[u8], zone: Option<&str>, net: DnsNet) -> Provider {
    let config = ProviderConfig::Rfc2136 { server, key: "uniproxy.".into(), algorithm: TsigAlg::HmacSha512, secret: TsigSecret::from_base64(&base64::engine::general_purpose::STANDARD.encode(secret)).unwrap(), zone: zone.map(str::to_owned) };
    Provider::new("p", config, net).unwrap()
}

fn with_key(mut state: State) -> State {
    state.key = Some(Tsig::new(parse("uniproxy").unwrap(), TsigAlg::HmacSha512, SECRET));
    state
}

#[test]
fn a_name_server_takes_signed_updates() {
    block_on(async {
        let dns = FakeDns::start(with_key(zones(&["com", "example.com"])));
        dns.state().txt.insert("_acme-challenge.a.example.com".into(), vec![OTHERS.into()]);
        let dir = state_dir("provider-update");
        let provider = Rc::new(rfc2136(dns.addr, SECRET, None, dns.net()));
        let (mut client, _) = client(wildcard_pair_script(), &dir, provider, Duration::from_secs(60)).await;
        went_through(client.issue(&["a.example.com", "*.a.example.com"]).await);
        assert_eq!(dns.txt("_acme-challenge.a.example.com"), [OTHERS]);
        assert!(dns.state().looks >= 2);
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn an_update_that_the_server_does_not_confirm_is_a_failure() {
    block_on(async {
        let dns = FakeDns::start(with_key(zones(&["example.com"])));
        let record = Record { name: "_acme-challenge.example.com".into(), value: "v".repeat(43) };
        let fails = |provider: Provider, says: &'static str| {
            let record = record.clone();
            async move {
                let e = provider.add("example.com", &record, soon()).await.unwrap_err().to_string();
                assert!(e.contains(says) && !e.contains("0123456789abcdef"), "{says}: {e}");
            }
        };
        fails(rfc2136(dns.addr, b"another secret altogether", None, dns.net()), "NOTAUTH").await;
        assert!(dns.txt(&record.name).is_empty());
        fails(rfc2136(dns.addr, SECRET, Some("example.net"), dns.net()), "not in the zone").await;
        fails(rfc2136(dns.addr, SECRET, Some("com"), dns.net()), "NOTAUTH").await;
        dns.state().refuses = 5;
        fails(rfc2136(dns.addr, SECRET, None, dns.net()), "REFUSED").await;
        dns.state().refuses = 0;
        // Anybody on the way could say that it is done.
        dns.state().unsigned = true;
        fails(rfc2136(dns.addr, SECRET, None, dns.net()), "not signed").await;
        dns.state().silent = true;
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        fails(rfc2136(gone, SECRET, Some("example.com"), dns.net()), "update of example.com").await;
    });
}

/// An acme-dns with one name `s.auth.test`, which `_acme-challenge.a.example.com` is an alias of.
fn acme_dns(dns: &FakeDns) -> (Provider, Rc<Cell<u32>>) {
    let state = dns.shared();
    let updates = Rc::new(Cell::new(0));
    let count = updates.clone();
    let (addr, ca) = serve(&["localhost"], move |req| {
        assert_eq!((req.method.as_str(), req.target.as_str()), ("POST", "/update"));
        if (req.header("x-api-user"), req.header("x-api-key")) != (Some("user"), Some("p4ssword")) {
            return raw("401 Unauthorized", &[], br#"{"error": "forbidden: p4ssword"}"#);
        }
        count.set(count.get() + 1);
        let v: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(v["subdomain"], "s");
        let mut state = state.lock().unwrap();
        let values = state.txt.entry("s.auth.test".into()).or_default();
        values.push(v["txt"].as_str().unwrap().to_owned());
        if values.len() > 2 {
            values.remove(0);
        }
        raw("200 OK", &[], b"{}")
    });
    let accounts = Accounts::parse(br#"{"*": {"username": "user", "password": "p4ssword", "subdomain": "s", "fulldomain": "s.auth.test"}, "bad.example.com": {"username": "x", "password": "p4ssword", "subdomain": "s"}}"#).unwrap();
    let config = ProviderConfig::AcmeDns { url: format!("https://localhost:{}", addr.port()), accounts, roots: RootsChoice::CustomCaPem(ca.into_bytes()) };
    (Provider::new("p", config, dns.net()).unwrap(), updates)
}

#[test]
fn acme_dns_has_room_for_one_order_at_a_time() {
    block_on(async {
        let mut state = zones(&["example.com", "auth.test"]);
        state.aliases = [("_acme-challenge.a.example.com", "s.auth.test")].into();
        let dns = FakeDns::start(state);
        let (provider, updates) = acme_dns(&dns);
        let provider = Rc::new(provider);
        let dirs = ["provider-acme-dns-1", "provider-acme-dns-2"].map(state_dir);
        let ended = Rc::new(Cell::new(0));
        for dir in &dirs {
            let (mut client, _) = client(wildcard_pair_script(), dir, provider.clone(), Duration::from_secs(60)).await;
            let ended = ended.clone();
            spawn(async move {
                went_through(client.issue(&["a.example.com", "*.a.example.com"]).await);
                ended.set(ended.get() + 1);
            });
        }
        let started = Instant::now();
        while ended.get() < 2 {
            assert!(started.elapsed() < Duration::from_secs(30), "one has taken the values of the other away");
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(updates.get(), 4);
        dirs.iter().for_each(|d| drop(std::fs::remove_dir_all(d)));

        let names = ["a.example.com", "b.example.com", "c.example.com"].map(str::to_owned);
        let e = provider.turn(&names, soon()).await.err().expect("three values for two places").to_string();
        assert!(e.contains("2 values"), "{e}");
        let record = Record { name: "_acme-challenge.bad.example.com".into(), value: "v".repeat(43) };
        let e = provider.add("bad.example.com", &record, soon()).await.unwrap_err().to_string();
        assert!(e.contains("401") && !e.contains("p4ssword"), "{e}");
    });
}

#[test]
fn a_webhook_hears_what_is_to_be_written_and_removed() {
    block_on(async {
        let dns = FakeDns::start(zones(&["example.com"]));
        for (auth, header) in [
            (HookAuth::Bearer(Hidden::new("h00k-token")), Some("Bearer h00k-token")),
            (HookAuth::Basic { user: "me".into(), password: Hidden::new("pass") }, Some("Basic bWU6cGFzcw==")),
            (HookAuth::None, None),
        ] {
            let state = dns.shared();
            let calls = Rc::new(RefCell::new(Vec::new()));
            let seen = calls.clone();
            let (addr, ca) = serve(&["localhost"], move |req| {
                assert_eq!(req.header("authorization"), header);
                assert_eq!(req.header("content-type"), Some("application/json"));
                let v: Value = serde_json::from_slice(&req.body).unwrap();
                let (name, value) = (v["fqdn"].as_str().unwrap().trim_end_matches('.').to_owned(), v["value"].as_str().unwrap().to_owned());
                let mut state = state.lock().unwrap();
                let values = state.txt.entry(name).or_default();
                match req.target.as_str() {
                    "/hook/present" => values.push(value),
                    "/hook/cleanup" => values.retain(|v| *v != value),
                    other => panic!("{other}"),
                }
                seen.borrow_mut().push(req.target.clone());
                raw("204 No Content", &[], b"")
            });
            let config = ProviderConfig::Webhook { url: format!("https://localhost:{}/hook/", addr.port()), auth, roots: RootsChoice::CustomCaPem(ca.into_bytes()) };
            let dir = state_dir("provider-hook");
            let (mut client, _) = client(dns_script(), &dir, Rc::new(Provider::new("p", config, dns.net()).unwrap()), Duration::from_secs(60)).await;
            went_through(client.issue(&["a.example.com"]).await);
            assert_eq!(*calls.borrow(), ["/hook/present", "/hook/cleanup"]);
            assert!(dns.txt("_acme-challenge.a.example.com").is_empty());
            let _ = std::fs::remove_dir_all(&dir);
        }
    });
}

#[test]
fn a_tsig_key_is_base64_and_not_shown() {
    let secret = TsigSecret::from_base64(" MDEyMzQ1Njc4OWFiY2RlZg==\n").unwrap();
    assert_eq!(format!("{secret:?}"), "<hidden>");
    for bad in ["", "not base64!", "c2hvcnQ="] {
        assert!(TsigSecret::from_base64(bad).unwrap_err().contains("TSIG"), "{bad}");
    }
}

#[test]
fn a_secret_goes_nowhere_without_tls_but_on_this_machine() {
    let hook = |url: &str| Provider::check(ProviderConfig::Webhook { url: url.into(), auth: HookAuth::None, roots: RootsChoice::WebPki });
    for good in ["https://hook.example.com/a", "http://localhost:8080", "http://127.0.0.1:1/x", "http://[::1]:1"] {
        assert!(hook(good).is_ok(), "{good}");
    }
    for bad in ["http://hook.example.com/", "http://10.0.0.1/", "ftp://localhost/", "https://user:pass@a.test/", ""] {
        assert!(hook(bad).is_err(), "{bad}");
    }
}

/// From behind a firewall only the resolvers can be reached.
#[test]
fn without_a_server_of_the_zone_the_resolvers_are_asked() {
    block_on(async {
        let dns = FakeDns::start(zones(&["example.com"]));
        let nobody = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let net = DnsNet::new(vec![dns.addr]).with_port(nobody.local_addr().unwrap().port());
        let record = Record { name: "_acme-challenge.example.com".into(), value: "v".repeat(43) };
        dns.state().txt.insert(record.name.clone(), vec![OTHERS.into(), record.value.clone()]);
        net.wait_until_seen(std::slice::from_ref(&record), None, soon()).await.unwrap();
        dns.state().silent = true;
        let started = Instant::now();
        let e = net.wait_until_seen(&[record], None, Instant::now() + Duration::from_secs(1)).await.unwrap_err().to_string();
        assert!(e.contains("no DNS server answers"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(20));
    });
}

#[test]
fn an_alias_that_leads_in_a_circle_is_no_name() {
    block_on(async {
        let mut state = zones(&["example.com"]);
        state.aliases = [("a.example.com", "b.example.com"), ("b.example.com", "a.example.com")].into();
        let dns = FakeDns::start(state);
        let e = dns.net().alias(&parse("a.example.com").unwrap()).await.unwrap_err().to_string();
        assert!(e.contains("CNAME"), "{e}");
        assert_eq!(dns.net().zone(&parse("x.y.example.com").unwrap()).await.unwrap(), parse("example.com").unwrap());
        assert!(dns.net().zone(&parse("example.net").unwrap()).await.is_err());
    });
}
