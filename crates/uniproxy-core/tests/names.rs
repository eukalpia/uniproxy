//! Servers given by name: found at the start, followed when they move.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_core::lb::{Algo, Pool, ServerSpec};
use uniproxy_core::names::{Names, Pace};
use uniproxy_core::upstream::connect;
use uniproxy_rt as rt;

/// A name service that a test changes as it goes.
#[derive(Default)]
struct Dns {
    names: Mutex<HashMap<String, Vec<SocketAddr>>>,
    asked: AtomicUsize,
}

impl Dns {
    fn set(&self, host: &str, addrs: &[&str]) {
        self.names.lock().unwrap().insert(host.into(), addrs.iter().map(|a| a.parse().unwrap()).collect());
    }

    fn watch(self: &Arc<Self>, names: &[(&str, u16)], pace: Pace) -> Names {
        let dns = self.clone();
        let lookup = move |host: &str, _: u16| {
            dns.asked.fetch_add(1, Ordering::SeqCst);
            let found = dns.names.lock().unwrap().get(host).cloned();
            found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such name"))
        };
        let names = Names::watch(names.iter().map(|&(h, p)| (h.to_string(), p)), pace, Arc::new(lookup));
        names.settle(Duration::from_secs(5));
        names
    }
}

/// Lookups happen only when something asks for them.
const RARELY: Pace = Pace { every: Duration::from_secs(3600), soon: Duration::from_millis(1) };
const OFTEN: Pace = Pace { every: Duration::from_millis(5), soon: Duration::from_millis(5) };

fn pool(names: &Names, host: &str, port: u16) -> Arc<Pool> {
    let pool = Pool::with_limits(vec![ServerSpec::new(names.addrs(host, port))], Algo::RoundRobin);
    names.attach(&pool.servers()[0]);
    pool
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(5), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[test]
fn a_server_follows_its_name() {
    let dns = Arc::new(Dns::default());
    dns.set("app", &["10.0.0.1:80", "10.0.0.2:80"]);
    let names = dns.watch(&[("app", 80)], OFTEN);
    let pool = pool(&names, "app", 80);
    let s = &pool.servers()[0];
    assert_eq!((s.name(), s.addr()), ("app:80", addr("10.0.0.1:80")));

    dns.set("app", &["10.0.0.2:80", "10.0.0.1:80"]);
    let asked = dns.asked.load(Ordering::SeqCst);
    until("two more lookups", || dns.asked.load(Ordering::SeqCst) > asked + 2);
    assert_eq!(s.addr(), addr("10.0.0.1:80"), "another order is not a move");

    dns.set("app", &["10.0.0.7:80"]);
    until("the move", || s.addr() == addr("10.0.0.7:80"));

    dns.names.lock().unwrap().clear();
    let asked = dns.asked.load(Ordering::SeqCst);
    until("two more lookups", || dns.asked.load(Ordering::SeqCst) > asked + 2);
    assert_eq!(s.addr(), addr("10.0.0.7:80"), "the last address stays while the name is not found");
    assert!(s.is_up());
}

#[test]
fn a_name_that_is_not_there_yet_gets_requests_once_it_is() {
    let dns = Arc::new(Dns::default());
    let names = dns.watch(&[("late", 80)], OFTEN);
    let pool = pool(&names, "late", 80);
    let picker = pool.picker(0);
    let client = "192.0.2.1".parse().unwrap();
    assert!(!pool.servers()[0].is_up());
    assert!(picker.pick(client, &[]).is_none());
    dns.set("late", &["10.0.0.1:80"]);
    until("the server", || picker.pick(client, &[]).is_some());
}

/// The name is looked up when the server cannot be reached, not at the next turn.
#[test]
fn an_unreachable_server_is_looked_for_at_once() {
    rt::block_on(async {
        let live = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (gone, live_at) = {
            let gone = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            (gone.local_addr().unwrap(), live.local_addr().unwrap())
        };
        let dns = Arc::new(Dns::default());
        dns.set("app", &[&gone.to_string()]);
        let names = dns.watch(&[("app", 80)], RARELY);
        let pool = pool(&names, "app", 80);
        let s = &pool.servers()[0];
        dns.set("app", &[&live_at.to_string()]);
        let limit = Duration::from_secs(1);
        let e = connect(s, limit).await.err().expect("nobody is at the old address");
        s.unreachable(&e);
        until("the new address", || s.addr() == live_at);
        assert_eq!(connect(s, limit).await.unwrap().addr, live_at);
    });
}

/// One server that is gone does not make one lookup per request.
#[test]
fn failures_do_not_flood_the_name_service() {
    let dns = Arc::new(Dns::default());
    dns.set("app", &["10.0.0.1:80"]);
    let pace = Pace { every: Duration::from_secs(3600), soon: Duration::from_secs(3600) };
    let names = dns.watch(&[("app", 80)], pace);
    let pool = pool(&names, "app", 80);
    for _ in 0..1000 {
        pool.servers()[0].lost();
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(dns.asked.load(Ordering::SeqCst), 1);
}

/// A name that takes long does not hold up the others, nor the start.
#[test]
fn a_slow_name_does_not_hold_up_the_others() {
    let lookup = |host: &str, port: u16| {
        if host == "slow" {
            std::thread::sleep(Duration::from_secs(2));
        }
        Ok(vec![SocketAddr::from(([10, 0, 0, 1], port))])
    };
    let list = (0..50).map(|i| (format!("quick{i}"), 80)).chain([("slow".to_string(), 80)]);
    let started = Instant::now();
    let names = Names::watch(list, RARELY, Arc::new(lookup));
    names.settle(Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!((0..50).all(|i| !names.addrs(&format!("quick{i}"), 80).list.is_empty()));
    assert!(names.addrs("slow", 80).list.is_empty());
}
