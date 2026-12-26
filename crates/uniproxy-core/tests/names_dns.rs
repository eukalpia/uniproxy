//! The addresses of servers from DNS servers that UniProxy asks itself.

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use support::dns::{NameServer, Zone, a, srv};
use uniproxy_core::lb::{Algo, Pool, ServerSpec};
use uniproxy_core::names::{DnsConfig, Names, Source, Sources, Target};
use uniproxy_dns::{Config, Family, Hold, Nameserver};

const AGES: Duration = Duration::from_secs(3600);

/// Asks `servers` ten times a second.
fn dns(servers: &[&NameServer]) -> DnsConfig {
    let nameservers = servers.iter().enumerate().map(|(i, s)| Nameserver { name: i.to_string(), addr: s.addr }).collect();
    let hold = Hold { nx: AGES, refused: AGES, timeout: AGES, other: AGES, ..Hold::default() };
    let client = Config {
        accept: Default::default(),
        nameservers,
        accepted_payload_size: 1232,
        resolve_retries: 2,
        timeout_resolve: Duration::from_millis(100),
        timeout_retry: Duration::from_millis(100),
        hold,
    };
    DnsConfig { client, prefer: Family::Ipv4, networks: Vec::new() }
}

fn only(config: DnsConfig) -> Sources {
    Sources { main: Source::Dns(config), zones: Vec::new(), records: None }
}

fn follow(target: Target, sources: &Sources) -> (Names, Arc<Pool>) {
    let names = Names::watch([target.clone()], sources).unwrap();
    names.settle(Duration::from_secs(5));
    let pool = Pool::with_limits(names.servers(&target).into_iter().map(ServerSpec::new).collect(), Algo::RoundRobin);
    pool.servers().iter().for_each(|s| names.attach(s));
    (names, pool)
}

fn at(pool: &Pool) -> Vec<String> {
    pool.servers().iter().filter(|s| s.is_up()).map(|s| s.addr().to_string()).collect()
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = std::time::Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(5), "timed out: {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn one(host: &str) -> Target {
    Target::One { host: host.into(), port: 80 }
}

#[test]
fn a_server_follows_its_name_and_keeps_it_when_dns_is_down() {
    let server = NameServer::start(Zone::from([("app.test", vec![a([10, 0, 0, 1])])]));
    let (_names, pool) = follow(one("app.test"), &only(dns(&[&server])));
    assert_eq!(at(&pool), ["10.0.0.1:80"]);
    server.set("app.test", vec![a([10, 0, 0, 2])]);
    until("the move", || at(&pool) == ["10.0.0.2:80"]);
    server.set("app.test", vec![]);
    server.after_queries(4);
    server.stop_answering();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(at(&pool), ["10.0.0.2:80"]);
}

/// `dns.hold`: whoever wants a name that is gone to take its server along.
#[test]
fn a_name_that_is_gone_for_longer_than_the_hold_takes_its_server_along() {
    let server = NameServer::start(Zone::from([("app.test", vec![a([10, 0, 0, 1])])]));
    let mut config = dns(&[&server]);
    config.client.hold.nx = Duration::from_millis(200);
    let (_names, pool) = follow(one("app.test"), &only(config));
    assert_eq!(at(&pool), ["10.0.0.1:80"]);
    server.set("app.test", vec![]);
    until("the end", || at(&pool).is_empty());
    server.set("app.test", vec![a([10, 0, 0, 3])]);
    until("the return", || at(&pool) == ["10.0.0.3:80"]);
}

#[test]
fn one_dead_dns_server_is_no_matter() {
    let dead = NameServer::start(Zone::new());
    dead.stop_answering();
    let live = NameServer::start(Zone::from([("app.test", vec![a([10, 0, 0, 1])])]));
    let (_names, pool) = follow(one("app.test"), &only(dns(&[&dead, &live])));
    assert_eq!(at(&pool), ["10.0.0.1:80"]);
}

/// Answers with a wrong id or to another question do not count, and do not end the wait for the
/// right one.
#[test]
fn forged_answers_are_ignored() {
    let server = NameServer::start(Zone::from([("app.test", vec![a([10, 0, 0, 1])])]));
    server.forge_first(a([6, 6, 6, 6]));
    let (_names, pool) = follow(one("app.test"), &only(dns(&[&server])));
    for _ in 0..3 {
        server.after_queries(1);
        assert_eq!(at(&pool), ["10.0.0.1:80"]);
    }
}

/// Every query comes from another port: an answer cannot be forged without seeing the query.
#[test]
fn queries_leave_from_different_ports() {
    let server = NameServer::start(Zone::from([("app.test", vec![a([10, 0, 0, 1])])]));
    let (_names, _pool) = follow(one("app.test"), &only(dns(&[&server])));
    server.after_queries(8);
    let mut ports = server.ports();
    let all = ports.len();
    ports.sort_unstable();
    ports.dedup();
    assert!(ports.len() > all / 2, "{} ports for {all} queries", ports.len());
}

/// 200 addresses do not fit into a datagram: they come over TCP.
#[test]
fn a_long_answer_is_fetched_over_tcp() {
    let many = (0..200).map(|i| a([10, 0, 1, i])).collect();
    let server = NameServer::start(Zone::from([("big.test", many)]));
    let target = Target::Each { host: "big.test".into(), port: 80, most: 200 };
    let (_names, pool) = follow(target, &only(dns(&[&server])));
    assert_eq!(at(&pool).len(), 200);
}

/// Each SRV record is a server: with its port, its weight, and the address of its own name.
#[test]
fn srv_records_are_servers() {
    const NAME: &str = "_http._tcp.app.test";
    let server = NameServer::start(Zone::from([
        (NAME, vec![srv(60, 8001, "one.test"), srv(20, 8002, "two.test")]),
        ("one.test", vec![a([10, 0, 0, 1])]),
        ("two.test", vec![a([10, 0, 0, 2])]),
    ]));
    let target = Target::Srv { name: NAME.into(), most: 3 };
    let (_names, pool) = follow(target, &only(dns(&[&server])));
    let weights = || pool.servers().iter().filter(|s| s.is_up()).map(|s| s.weight()).collect::<Vec<_>>();
    assert_eq!((at(&pool), weights()), (vec!["10.0.0.1:8001".to_string(), "10.0.0.2:8002".into()], vec![60, 20]));

    // The second one goes, and the first gets another weight. The operator's own stays until
    // the record changes.
    pool.servers()[0].set_weight(5);
    server.after_queries(4);
    assert_eq!(weights()[0], 5);
    server.set(NAME, vec![srv(30, 8001, "one.test")]);
    until("the change", || (at(&pool), weights()) == (vec!["10.0.0.1:8001".to_string()], vec![30]));
}

/// The longest zone answers; the rest goes to the main servers. SRV records need a DNS server.
#[test]
fn zones_have_dns_servers_of_their_own() {
    let zone = |ip| NameServer::start(Zone::from([("app.corp.test", vec![a(ip)]), ("notcorp.test", vec![a(ip)])]));
    let [main, wide, narrow] = [zone([10, 0, 0, 1]), zone([10, 0, 0, 2]), zone([10, 0, 0, 3])];
    let sources = Sources {
        main: Source::Dns(dns(&[&main])),
        zones: vec![("test".into(), Source::Dns(dns(&[&wide]))), ("corp.test".into(), Source::Dns(dns(&[&narrow])))],
        records: None,
    };
    assert_eq!(at(&follow(one("app.corp.test"), &sources).1), ["10.0.0.3:80"]);
    assert_eq!(at(&follow(one("notcorp.test"), &sources).1), ["10.0.0.2:80"], "a zone ends at a dot");

    let srv = Target::Srv { name: "_http._tcp.app".into(), most: 1 };
    let e = Names::watch([srv], &Sources::system()).err().expect("nobody to ask");
    assert!(e.contains("dns.servers"), "{e}");
}

/// What `show resolvers` tells about each server.
#[test]
fn queries_and_answers_are_counted() {
    let good = NameServer::start(Zone::from([("app.test", vec![a([10, 0, 0, 1])])]));
    let mute = NameServer::start(Zone::new());
    mute.stop_answering();
    let (names, pool) = follow(one("app.test"), &only(dns(&[&good, &mute])));
    good.set("app.test", vec![a([10, 0, 0, 2])]);
    until("the move", || at(&pool) == ["10.0.0.2:80"]);
    good.set("app.test", vec![]);
    let count = |server: usize, name: &str| {
        let r = &names.resolvers()[0];
        assert_eq!((r.name.as_str(), r.servers.len()), ("dns", 2));
        r.servers[server].1.all().into_iter().find(|c| c.0 == name).unwrap().1
    };
    until("what has no such name", || count(0, "nx") > 0);
    until("no answer", || count(1, "timeout") > 0);
    assert!(count(0, "sent") >= count(0, "valid") + count(0, "nx") && count(0, "valid") >= 2);
    assert_eq!((count(0, "update"), count(1, "valid"), count(1, "update")), (2, 0, 0));
}
