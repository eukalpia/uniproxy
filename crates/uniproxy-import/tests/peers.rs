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

/// `enabled` re-enables a section, and a section is enabled anyway.
#[test]
fn enabled_in_a_peers_section_changes_nothing() {
    let plain = ok(&with_table("peers mypeers")).0;
    let src = with_table("peers mypeers").replacen("peers mypeers\n", "peers mypeers\n    enabled\n", 1);
    assert!(src.contains("    enabled\n"), "{src}");
    let (cfg, _) = ok(&src);
    let names = |c: &uniproxy_config::Config| c.peers[0].members.iter().map(|m| m.name.clone()).collect::<Vec<_>>();
    assert_eq!(names(&cfg), names(&plain));
}

#[test]
fn a_disabled_peers_section_is_left_out_and_its_tables_stay_local() {
    let src = with_table("peers mypeers recv-only").replacen("peers mypeers\n", "peers mypeers\n    disabled\n", 1);
    let (cfg, diags) = ok(&src);
    assert!(cfg.peers.is_empty());
    assert!(cfg.stick_tables[0].peers.is_none() && !cfg.stick_tables[0].recv_only);
    assert!(diags.iter().any(|d| d.message.contains("disabled")), "{diags:#?}");
    // A later `enabled` switches it on again.
    let src = src.replacen("    disabled\n", "    disabled\n    enabled\n", 1);
    assert_eq!(ok(&src).0.peers.len(), 1);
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

/// A peers section whose local member listens with TLS, given the `bind` line's options.
fn tls_peers(bind_opts: &str) -> String {
    format!("global\n    localpeer pa\npeers mypeers\n    bind 10.0.0.1:10000 {bind_opts}\n    peer pa\n    peer pb 10.0.0.2:10000\nfrontend web\n    bind :8080\n    mode http\n    default_backend app\nbackend app\n    mode http\n    server s1 10.0.0.1:8080\n")
}

#[test]
fn ssl_with_verify_required_becomes_tls_with_any_name_and_a_warning() {
    let src = tls_peers("ssl crt /etc/haproxy/peer.pem ca-file /etc/haproxy/peers-ca.pem verify required");
    let (cfg, diags) = ok(&src);
    let t = cfg.peers[0].tls.as_ref().expect("tls");
    assert_eq!(t.cert.to_str(), Some("/etc/haproxy/peer.pem"));
    assert_eq!(t.key.to_str(), Some("/etc/haproxy/peer.pem"), "HAProxy keeps the key in the crt file");
    assert_eq!(t.ca.to_str(), Some("/etc/haproxy/peers-ca.pem"));
    assert!(t.any_name);
    assert!(diags.iter().any(|d| d.severity == Severity::Warning && d.message.contains("any_name")), "{diags:?}");
}

#[test]
fn a_plain_bind_stays_plain() {
    let (cfg, _) = ok(&tls_peers(""));
    assert!(cfg.peers[0].tls.is_none());
}

#[test]
fn ssl_needs_crt_ca_file_and_verify_required() {
    let e = errors(&tls_peers("ssl ca-file /x verify required"));
    assert!(e.iter().any(|m| m.contains("crt")), "{e:?}");
    let e = errors(&tls_peers("ssl crt /x verify required"));
    assert!(e.iter().any(|m| m.contains("ca-file")), "{e:?}");
    let e = errors(&tls_peers("ssl crt /x ca-file /y verify optional"));
    assert!(e.iter().any(|m| m.contains("verify required")), "{e:?}");
    let e = errors(&tls_peers("ssl crt /x ca-file /y"));
    assert!(e.iter().any(|m| m.contains("verify required")), "{e:?}");
}

#[test]
fn tls_options_without_ssl_and_other_bind_options_are_errors() {
    let e = errors(&tls_peers("ca-file /y verify required"));
    assert!(e.iter().any(|m| m.contains("без ssl")), "{e:?}");
    let e = errors(&tls_peers("ssl crt /x ca-file /y verify required alpn h2"));
    assert!(e.iter().any(|m| m.contains("alpn")), "{e:?}");
}

#[test]
fn the_written_yaml_carries_any_name() {
    let c = conv(&tls_peers("ssl crt /etc/haproxy/peer.pem ca-file /etc/haproxy/peers-ca.pem verify required"));
    let yaml = c.yaml.expect("yaml");
    assert!(yaml.contains("any_name: true"), "{yaml}");
}
