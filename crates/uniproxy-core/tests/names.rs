//! Servers given by name: found at the start, followed when they move.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uniproxy_core::lb::{Algo, Pool, ServerSpec};
use uniproxy_core::names::{Names, Pace, Source, Sources, Target};
use uniproxy_core::upstream::connect;
use uniproxy_rt as rt;

/// A name service that a test changes as it goes.
#[derive(Default)]
struct Hosts {
    names: Mutex<HashMap<String, Vec<SocketAddr>>>,
    asked: AtomicUsize,
}

impl Hosts {
    fn set(&self, host: &str, addrs: &[&str]) {
        self.names.lock().unwrap().insert(host.into(), addrs.iter().map(|a| a.parse().unwrap()).collect());
    }

    fn sources(self: &Arc<Self>, pace: Pace) -> Sources {
        let hosts = self.clone();
        let lookup = move |host: &str, _: u16| {
            hosts.asked.fetch_add(1, Ordering::SeqCst);
            let found = hosts.names.lock().unwrap().get(host).cloned();
            found.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such name"))
        };
        Sources { main: Source::System { lookup: Arc::new(lookup), pace }, zones: Vec::new(), records: None }
    }

    /// Two more lookups have ended: nothing from before is on its way.
    fn settle(&self) {
        let asked = self.asked.load(Ordering::SeqCst);
        until("two more lookups", || self.asked.load(Ordering::SeqCst) > asked + 2);
    }
}

/// Lookups happen only when something asks for them.
const RARELY: Pace = Pace { every: Duration::from_secs(3600), soon: Duration::from_millis(1) };
const OFTEN: Pace = Pace { every: Duration::from_millis(5), soon: Duration::from_millis(5) };

fn one(host: &str, port: u16) -> Target {
    Target::One { host: host.into(), port }
}

fn each(host: &str, port: u16, most: usize) -> Target {
    Target::Each { host: host.into(), port, most }
}

/// The servers of `target`, followed.
fn follow(target: Target, sources: &Sources) -> (Names, Arc<Pool>) {
    let names = Names::watch([target.clone()], sources).unwrap();
    names.settle(Duration::from_secs(5));
    let pool = Pool::with_limits(names.servers(&target).into_iter().map(ServerSpec::new).collect(), Algo::RoundRobin);
    pool.servers().iter().for_each(|s| names.attach(s));
    (names, pool)
}

/// The addresses of the servers that get requests.
fn at(pool: &Pool) -> Vec<String> {
    pool.servers().iter().filter(|s| s.is_up()).map(|s| s.addr().to_string()).collect()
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
    let hosts = Arc::new(Hosts::default());
    hosts.set("app", &["10.0.0.1:80", "10.0.0.2:80"]);
    let (_names, pool) = follow(one("app", 80), &hosts.sources(OFTEN));
    let s = &pool.servers()[0];
    assert_eq!((s.name(), s.addr()), ("app:80", addr("10.0.0.1:80").into()));

    hosts.set("app", &["10.0.0.2:80", "10.0.0.1:80"]);
    hosts.settle();
    assert_eq!(s.addr(), addr("10.0.0.1:80").into(), "another order is not a move");

    hosts.set("app", &["10.0.0.7:80"]);
    until("the move", || s.addr() == addr("10.0.0.7:80").into());

    hosts.names.lock().unwrap().clear();
    hosts.settle();
    assert_eq!(s.addr(), addr("10.0.0.7:80").into(), "the last address stays while the name is not found");
    assert!(s.is_up());
}

/// The servers are made before anybody is asked for their names; and then they are as if they had had their addresses
/// from the start.
#[test]
fn nobody_is_asked_before_it_begins() {
    let hosts = Arc::new(Hosts::default());
    hosts.set("app", &["10.0.0.1:80", "10.0.0.2:80"]);
    let targets = [one("app", 80), one("late", 80)];
    let names = Names::of(targets.clone(), &hosts.sources(OFTEN)).unwrap();
    assert!(names.asks_system());
    let spec = |addrs| ServerSpec { slowstart: Some(Duration::from_secs(600)), weight: 100, ..ServerSpec::new(addrs) };
    let pool = Pool::with_limits(targets.iter().flat_map(|t| names.servers(t)).map(spec).collect(), Algo::RoundRobin);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!((hosts.asked.load(Ordering::SeqCst), at(&pool).len()), (0, 0));

    names.begin().unwrap();
    names.begin().unwrap();
    names.settle(Duration::from_secs(5));
    pool.servers().iter().for_each(|s| names.attach(s));
    assert_eq!(at(&pool), ["10.0.0.1:80"]);
    let (app, late) = (&pool.servers()[0], &pool.servers()[1]);
    assert_eq!((app.effective_weight(), app.past().went_down), (100, 0), "it does not warm up: it was not away");
    // They are followed from now on, and one that comes later comes back.
    hosts.set("app", &["10.0.0.7:80"]);
    until("the move", || app.addr() == addr("10.0.0.7:80").into());
    hosts.set("late", &["10.0.0.9:80"]);
    until("the one that was not there", || late.is_up());
    assert_eq!(late.effective_weight(), 1);
}

#[test]
fn servers_of_our_own_choice_need_no_file_of_the_system() {
    let dns = Source::Dns(uniproxy_core::names::DnsConfig { client: uniproxy_dns::Config::default(), prefer: uniproxy_dns::Family::Ipv4, networks: Vec::new() });
    let hosts = Arc::new(Hosts::default());
    let sources = Sources { main: dns, zones: vec![("lan".into(), hosts.sources(OFTEN).main)], records: None };
    assert!(!Names::of([one("app.example", 80)], &sources).unwrap().asks_system());
    assert!(Names::of([one("app.example", 80), one("app.lan", 80)], &sources).unwrap().asks_system());
}

/// An address that the operator sets lasts until the next answer, also when that is the same as before.
#[test]
fn the_next_answer_replaces_an_address_set_by_hand() {
    let hosts = Arc::new(Hosts::default());
    hosts.set("app", &["10.0.0.1:80", "10.0.0.2:80"]);
    let (_names, pool) = follow(one("app", 80), &hosts.sources(OFTEN));
    let s = &pool.servers()[0];
    s.move_to(vec![addr("10.9.9.9:80")]);
    until("the address of the name", || s.addr() == addr("10.0.0.1:80").into());
    // One of the addresses of the name is as good as another.
    s.move_to(vec![addr("10.0.0.2:80")]);
    hosts.settle();
    assert_eq!(s.addr(), addr("10.0.0.2:80").into());
}

#[test]
fn a_name_that_is_not_there_yet_gets_requests_once_it_is() {
    let hosts = Arc::new(Hosts::default());
    let (_names, pool) = follow(one("late", 80), &hosts.sources(OFTEN));
    let picker = pool.picker(0);
    let client: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    assert!(!pool.servers()[0].is_up());
    assert!(picker.pick(client, &[]).is_none());
    hosts.set("late", &["10.0.0.1:80"]);
    until("the server", || picker.pick(client, &[]).is_some());
}

/// The name is looked up when the server cannot be reached, not at the next turn.
#[test]
fn an_unreachable_server_is_looked_for_at_once() {
    rt::block_on(async {
        let live = rt::TcpListener::bind(addr("127.0.0.1:0")).unwrap();
        let live_at = live.local_addr().unwrap();
        let gone = rt::TcpListener::bind(addr("127.0.0.1:0")).unwrap().local_addr().unwrap();
        let hosts = Arc::new(Hosts::default());
        hosts.set("app", &[&gone.to_string()]);
        let (_names, pool) = follow(one("app", 80), &hosts.sources(RARELY));
        let s = &pool.servers()[0];
        hosts.set("app", &[&live_at.to_string()]);
        let limit = Duration::from_secs(1);
        let e = connect(s, limit).await.err().expect("nobody is at the old address");
        s.unreachable(&e);
        until("the new address", || s.addr() == live_at.into());
        assert_eq!(connect(s, limit).await.unwrap().addr, live_at.into());
    });
}

/// The answer that is on its way may be from before the server moved.
#[test]
fn a_server_that_is_lost_during_a_lookup_is_looked_for_again() {
    let (go, gate) = std::sync::mpsc::channel::<()>();
    let (gate, asked) = (Mutex::new(gate), AtomicUsize::new(0));
    let lookup = move |_: &str, _: u16| {
        let before = asked.fetch_add(1, Ordering::SeqCst) == 0;
        if before {
            gate.lock().unwrap().recv().unwrap();
        }
        Ok(vec![addr(if before { "10.0.0.1:80" } else { "10.0.0.2:80" })])
    };
    let sources = Sources { main: Source::System { lookup: Arc::new(lookup), pace: RARELY }, zones: Vec::new(), records: None };
    let target = one("app", 80);
    let names = Names::watch([target.clone()], &sources).unwrap();
    let pool = Pool::with_limits(names.servers(&target).into_iter().map(ServerSpec::new).collect(), Algo::RoundRobin);
    let s = &pool.servers()[0];
    names.attach(s);
    std::thread::sleep(Duration::from_millis(50)); // the lookup has begun
    s.lost();
    go.send(()).unwrap();
    until("the second lookup", || at(&pool) == ["10.0.0.2:80"]);
}

/// One server that is gone does not make one lookup per request.
#[test]
fn failures_do_not_flood_the_name_service() {
    let hosts = Arc::new(Hosts::default());
    hosts.set("app", &["10.0.0.1:80"]);
    let pace = Pace { every: Duration::from_secs(3600), soon: Duration::from_secs(3600) };
    let (_names, pool) = follow(one("app", 80), &hosts.sources(pace));
    for _ in 0..1000 {
        pool.servers()[0].lost();
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(hosts.asked.load(Ordering::SeqCst), 1);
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
    let targets = (0..50).map(|i| one(&format!("quick{i}"), 80)).chain([one("slow", 80)]);
    let started = Instant::now();
    let sources = Sources { main: Source::System { lookup: Arc::new(lookup), pace: RARELY }, zones: Vec::new(), records: None };
    let names = Names::watch(targets, &sources).unwrap();
    names.settle(Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_secs(1));
    let known = |host: &str| !names.servers(&one(host, 80))[0].list.is_empty();
    assert!((0..50).all(|i| known(&format!("quick{i}"))));
    assert!(!known("slow"));
}

/// `replicas`: containers come and go, and those that stay keep their place.
#[test]
fn every_address_of_a_name_is_a_server_of_its_own() {
    let hosts = Arc::new(Hosts::default());
    hosts.set("app", &["10.0.0.1:80", "10.0.0.2:80"]);
    let (_names, pool) = follow(each("app", 80, 3), &hosts.sources(OFTEN));
    let names: Vec<_> = pool.servers().iter().map(|s| s.name().to_string()).collect();
    assert_eq!(names, ["app:80/1", "app:80/2", "app:80/3"]);
    assert_eq!(at(&pool), ["10.0.0.1:80", "10.0.0.2:80"]);

    hosts.set("app", &["10.0.0.4:80", "10.0.0.2:80", "10.0.0.3:80"]);
    until("the third", || pool.servers().iter().filter(|s| s.is_up()).count() == 3);
    assert_eq!(at(&pool), ["10.0.0.4:80", "10.0.0.2:80", "10.0.0.3:80"]);

    hosts.set("app", &["10.0.0.3:80"]);
    until("two gone", || pool.servers().iter().filter(|s| s.is_up()).count() == 1);
    assert_eq!((at(&pool), pool.servers()[2].is_up()), (vec!["10.0.0.3:80".to_string()], true));

    // More than there is room for: the rest waits.
    hosts.set("app", &["10.0.0.5:80", "10.0.0.6:80", "10.0.0.7:80", "10.0.0.3:80"]);
    until("full", || at(&pool) == ["10.0.0.5:80", "10.0.0.6:80", "10.0.0.3:80"]);
}

/// Two routes with the same name: one server and one lookup for both, and room for the greater
/// number of replicas.
#[test]
fn targets_with_one_name_share_the_lookup() {
    let hosts = Arc::new(Hosts::default());
    hosts.set("app", &["10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"]);
    let targets = [each("app", 80, 1), each("app", 80, 3), each("app", 80, 2)];
    let names = Names::watch(targets.clone(), &hosts.sources(RARELY)).unwrap();
    names.settle(Duration::from_secs(5));
    let found = targets.map(|t| names.servers(&t).iter().filter(|a| !a.list.is_empty()).count());
    assert_eq!((found, hosts.asked.load(Ordering::SeqCst)), ([1, 3, 2], 1));
}
