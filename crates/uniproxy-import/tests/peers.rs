//! `peers` sections, `peers` and `recv-only` on a stick table: what carries over to `peers:`, and
//! what HAProxy has that UniProxy does not do (named as an error).

use crate::common::*;
use uniproxy_config::model::*;
use uniproxy_import::Severity;

const PEERS: &str = "global\n    localpeer pa\npeers mypeers\n    peer pa 10.0.0.1:10000\n    peer pb 10.0.0.2:10000\n";

fn with_table(table: &str) -> String {
    format!("{PEERS}frontend web\n    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    stick-table type ip size 1k expire 10m store http_req_rate(10s),gpc0 {table}\n    stick on src\n    server s1 10.0.0.1:8080\n")
}

fn errors(src: &str) -> Vec<String> {
    conv(src).diagnostics.iter().filter(|d| d.severity == Severity::Error).map(|d| d.message.clone()).collect()
}

#[test]
fn a_peers_section_becomes_peers_with_its_local_member() {
    let (cfg, _) = ok(&with_table("peers mypeers"));
    let p = &cfg.peers[0];
    assert_eq!(p.name, "mypeers");
    assert_eq!(p.localpeer.as_deref(), Some("pa"));
    let names: Vec<&str> = p.members.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["pa", "pb"]);
    assert!(matches!(&p.members[1].address, Address::Ip(a) if a.port() == 10000));
}

#[test]
fn a_stick_table_with_peers_keeps_its_section() {
    let (cfg, _) = ok(&with_table("peers mypeers"));
    let t = &cfg.stick_tables[0];
    assert_eq!(t.peers.as_ref().map(|r| r.name.as_str()), Some("mypeers"));
    assert!(!t.recv_only);
}

#[test]
fn recv_only_on_a_table_with_peers_is_kept() {
    let (cfg, _) = ok(&with_table("peers mypeers recv-only"));
    assert!(cfg.stick_tables[0].recv_only);
}

#[test]
fn the_local_member_can_take_the_bind_address() {
    let src = "global\n    localpeer pa\npeers mypeers\n    bind 10.0.0.1:10000\n    server pa\n    server pb 10.0.0.2:10000\n";
    let (cfg, _) = ok(&format!("{src}frontend web\n    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    stick-table type ip size 1k store gpc0 peers mypeers\n    stick on src\n    server s1 10.0.0.1:8080\n"));
    assert!(matches!(&cfg.peers[0].members[0].address, Address::Ip(a) if a.port() == 10000));
}

#[test]
fn a_table_that_writes_to_another_is_left_out_and_its_rules_say_so() {
    let d = fail(&with_table("peers mypeers write-to other"));
    assert!(d.iter().any(|d| d.message.contains("write-to")), "{d:?}");
    assert!(d.iter().any(|d| d.message.contains("no stick table 'app'")), "{d:?}");
}

#[test]
fn a_member_with_no_address_that_is_not_local_is_an_error() {
    let src = "global\n    localpeer pa\npeers mypeers\n    server pa 10.0.0.1:10000\n    server pb\nfrontend web\n    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    stick-table type ip size 1k store gpc0 peers mypeers\n    stick on src\n    server s1 10.0.0.1:8080\n";
    let e = errors(src);
    assert!(e.iter().any(|m| m.contains("pb")), "{e:?}");
}

#[test]
fn shards_and_a_member_shard_become_the_shards_of_the_output() {
    let src = "global\n    localpeer pa\npeers mypeers\n    shards 2\n    peer pa 10.0.0.1:10000\n    peer pb 10.0.0.2:10000 shard 1\n    peer pc 10.0.0.3:10000 shard 2\nfrontend web\n    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    stick-table type ip size 1k store gpc0 peers mypeers\n    stick on src\n    server s1 10.0.0.1:8080\n";
    let (cfg, _) = ok(src);
    let p = &cfg.peers[0];
    assert_eq!(p.shards, 2);
    let shards: Vec<u32> = p.members.iter().map(|m| m.shard).collect();
    assert_eq!(shards, [0, 1, 2]);
}

#[test]
fn a_member_shard_above_the_shards_is_an_error_that_names_it() {
    let src = "global\n    localpeer pa\npeers mypeers\n    shards 2\n    peer pa 10.0.0.1:10000\n    peer pb 10.0.0.2:10000 shard 3\nfrontend web\n    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    stick-table type ip size 1k store gpc0 peers mypeers\n    stick on src\n    server s1 10.0.0.1:8080\n";
    let e = errors(src);
    assert!(e.iter().any(|m| m.contains("shard 3")), "{e:?}");
}
