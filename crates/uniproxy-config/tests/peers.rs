//! `peers` sections and the `peers` reference of a stick table: what they take and what is refused.

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

fn load(src: &str) -> Config {
    match from_yaml(src, "config.yaml") {
        Ok(c) => c,
        Err(list) => {
            let lines: Vec<String> = list.iter().map(|e| e.to_string()).collect();
            panic!("expected Ok, got errors:\n{}", lines.join("\n"));
        }
    }
}

fn errs(src: &str) -> Vec<String> {
    match from_yaml(src, "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

const PEERS: &str = "peers:\n  pp:\n    localpeer: pa\n    members:\n      pa: { address: \"127.0.0.1:10000\" }\n      pb: { address: \"10.0.0.2:10000\" }\n";

#[test]
fn a_peers_section_takes_its_members_in_order() {
    let c = load(&format!("{PEERS}sites:\n  a.com:\n    to: a:1\n"));
    let p = &c.peers[0];
    assert_eq!(p.name, "pp");
    assert_eq!(p.localpeer.as_deref(), Some("pa"));
    let names: Vec<&str> = p.members.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["pa", "pb"]);
    assert!(matches!(&p.members[1].address, Address::Ip(a) if a.port() == 10000));
}

#[test]
fn localpeer_is_optional() {
    let c = load("peers:\n  pp:\n    members:\n      pa: { address: \":10000\" }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(c.peers[0].localpeer, None);
    assert!(matches!(c.peers[0].members[0].address, Address::Any { port: 10000 }));
}

#[test]
fn a_stick_table_takes_the_peers_section_it_syncs_with() {
    let c = load(&format!("{PEERS}stick_tables:\n  t: {{ type: ip, size: 1k, expire: 1m, store: [conn_cur], peers: pp }}\nsites:\n  a.com:\n    to: a:1\n"));
    let r = c.stick_tables[0].peers.as_ref().expect("peers reference");
    assert_eq!(r.name, "pp");
    assert_eq!(c.stick_tables[0].line, 8);
}

#[test]
fn a_table_without_peers_has_no_reference() {
    let c = load("stick_tables:\n  t: { type: ip, size: 1k }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(c.stick_tables[0].peers.is_none());
}

#[test]
fn a_reference_to_an_undeclared_section_is_an_error_at_its_place() {
    let e = errs("stick_tables:\n  t: { type: ip, size: 1k, peers: nope }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("nope") && e[0].contains("не объявлена"), "{e:?}");
}

#[test]
fn localpeer_must_be_a_member() {
    let e = errs("peers:\n  pp:\n    localpeer: zz\n    members:\n      pa: { address: \"127.0.0.1:10000\" }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("zz"), "{e:?}");
}

#[test]
fn a_member_address_is_an_ip_or_a_host_name_with_a_port() {
    let c = load("peers:\n  pp:\n    members:\n      pa: { address: \"mail.internal:10000\" }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(matches!(&c.peers[0].members[0].address, Address::Name { host, port: 10000 } if host == "mail.internal"));
    let e = errs("peers:\n  pp:\n    members:\n      pa: { address: \"/run/peers.sock\" }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(e.len(), 1, "{e:?}");
}

#[test]
fn duplicate_sections_and_members_are_errors() {
    let dup_section = format!("{PEERS}{PEERS}sites:\n  a.com:\n    to: a:1\n");
    assert!(!errs(&dup_section).is_empty());
    let dup_member = "peers:\n  pp:\n    members:\n      pa: { address: \":1\" }\n      pa: { address: \":2\" }\nsites:\n  a.com:\n    to: a:1\n";
    assert!(!errs(dup_member).is_empty());
}

#[test]
fn options_not_supported_yet_are_errors_not_ignored() {
    let e = errs("peers:\n  pp:\n    tls: { cert: a, key: b }\n    members:\n      pa: { address: \":1\" }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(!e.is_empty());
}

#[test]
fn recv_only_is_a_stick_table_option_that_needs_peers() {
    let c = load(&format!("{PEERS}stick_tables:\n  t: {{ type: ip, size: 1k, peers: pp, recv_only: true }}\nsites:\n  a.com:\n    to: a:1\n"));
    assert!(c.stick_tables[0].recv_only);
    let e = errs("stick_tables:\n  t: { type: ip, size: 1k, recv_only: true }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(e.iter().any(|m| m.contains("recv_only")), "{e:?}");
}

#[test]
fn peers_max_updates_is_a_limit_with_default_200() {
    assert_eq!(load("sites:\n  a.com:\n    to: a:1\n").limits.peers_max_updates, 200);
    let c = load("limits: { peers_max_updates: 50 }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(c.limits.peers_max_updates, 50);
    assert!(!errs("limits: { peers_max_updates: 0 }\nsites:\n  a.com:\n    to: a:1\n").is_empty());
}

#[test]
fn what_peers_does_not_do_yet_is_refused_by_name() {
    for key in ["shards: 2", "write_to: other"] {
        let src = format!("{PEERS}stick_tables:\n  t: {{ type: ip, size: 1k, peers: pp, {key} }}\nsites:\n  a.com:\n    to: a:1\n");
        let e = errs(&src);
        let name = key.split(':').next().unwrap();
        assert!(e.iter().any(|m| m.contains(name)), "{key}: {e:?}");
    }
    let e = errs(&format!("{PEERS}peers_extra: 1\nsites:\n  a.com:\n    to: a:1\n"));
    assert!(!e.is_empty());
}

#[test]
fn a_peers_tls_block_needs_cert_key_and_ca() {
    let c = load("peers:\n  pp:\n    tls: { cert: a.pem, key: a.key, ca: ca.pem }\n    members:\n      pa: { address: \":1\" }\nsites:\n  a.com:\n    to: a:1\n");
    let t = c.peers[0].tls.as_ref().unwrap();
    assert_eq!(t.ca.to_str(), Some("ca.pem"));
    let e = errs("peers:\n  pp:\n    tls: { cert: a.pem, key: a.key }\n    members:\n      pa: { address: \":1\" }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(e.iter().any(|m| m.contains("ca")), "{e:?}");
}

#[test]
fn any_name_is_false_by_default_and_read_when_given() {
    let base = "peers:\n  pp:\n    tls: { cert: a.pem, key: a.key, ca: ca.pem%X }\n    members:\n      pa: { address: \":1\" }\nsites:\n  a.com:\n    to: a:1\n";
    let strict = load(&base.replace("%X", ""));
    assert!(!strict.peers[0].tls.as_ref().unwrap().any_name);
    let shared = load(&base.replace("%X", ", any_name: true"));
    assert!(shared.peers[0].tls.as_ref().unwrap().any_name);
    let off = load(&base.replace("%X", ", any_name: false"));
    assert!(!off.peers[0].tls.as_ref().unwrap().any_name);
}

#[test]
fn any_name_must_be_a_boolean() {
    let e = errs("peers:\n  pp:\n    tls: { cert: a.pem, key: a.key, ca: ca.pem, any_name: \"maybe\" }\n    members:\n      pa: { address: \":1\" }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(!e.is_empty(), "a text is no boolean");
}

#[test]
fn allow_takes_networks_and_addresses_and_refuses_the_rest() {
    use uniproxy_config::model::{Net, allowed};
    let c = load("peers:\n  pp:\n    allow: [\"10.0.0.0/8\", \"192.168.1.5\", \"2001:db8::/32\"]\n    members:\n      pa: { address: \":1\" }\nsites:\n  a.com:\n    to: a:1\n");
    let nets = &c.peers[0].allow;
    assert_eq!(nets.len(), 3);
    assert!(allowed(nets, "10.200.3.4".parse().unwrap()));
    assert!(!allowed(nets, "11.0.0.1".parse().unwrap()));
    assert!(allowed(nets, "192.168.1.5".parse().unwrap()));
    assert!(!allowed(nets, "192.168.1.6".parse().unwrap()));
    assert!(allowed(nets, "2001:db8::77".parse().unwrap()));
    assert!(!allowed(nets, "::1".parse().unwrap()));
    assert!(!Net { addr: "10.0.0.0".parse().unwrap(), prefix: 8 }.contains("2001:db8::1".parse().unwrap()));
    let zero = Net { addr: "0.0.0.0".parse().unwrap(), prefix: 0 };
    assert!(zero.contains("203.0.113.9".parse().unwrap()));
    let e = errs("peers:\n  pp:\n    allow: [\"10.0.0.0/40\"]\n    members:\n      pa: { address: \":1\" }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(e.iter().any(|m| m.contains("10.0.0.0/40")), "{e:?}");
}

#[test]
fn shards_of_a_section_and_the_shard_of_a_member_are_kept() {
    let c = load("peers:\n  pp:\n    shards: 3\n    members:\n      pa: { address: \":1\" }\n      pb: { address: \"10.0.0.2:1\", shard: 2 }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(c.peers[0].shards, 3);
    assert_eq!(c.peers[0].members[0].shard, 0);
    assert_eq!(c.peers[0].members[1].shard, 2);
}

#[test]
fn a_shard_outside_the_shards_of_the_section_is_an_error_and_so_is_shard_without_shards() {
    let e = errs("peers:\n  pp:\n    shards: 2\n    members:\n      pb: { address: \"10.0.0.2:1\", shard: 3 }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(e.iter().any(|m| m.contains("shard 3")), "{e:?}");
    let e = errs("peers:\n  pp:\n    members:\n      pb: { address: \"10.0.0.2:1\", shard: 1 }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(e.iter().any(|m| m.contains("shards")), "{e:?}");
    let e = errs("peers:\n  pp:\n    shards: 0\n    members:\n      pa: { address: \":1\" }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(!e.is_empty());
}

#[test]
fn a_member_shard_is_1_to_256_and_a_huge_or_zero_one_is_an_error_not_a_wrapped_one() {
    let base = |shard: &str| format!("peers:\n  pp:\n    shards: 4\n    members:\n      pb: {{ address: \"10.0.0.2:1\", shard: {shard} }}\nsites:\n  a.com:\n    to: a:1\n");
    let e = errs(&base("4294967297"));
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("от 1 до 256"), "{e:?}");
    let e = errs(&base("0"));
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("от 1 до 256"), "{e:?}");
    assert_eq!(load(&base("4")).peers[0].members[0].shard, 4);
}

#[test]
fn a_member_shard_without_shards_is_one_error_not_two() {
    let e = errs("peers:\n  pp:\n    members:\n      pb: { address: \"10.0.0.2:1\", shard: 1 }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("shards"), "{e:?}");
}

#[test]
fn a_member_shard_above_shards_is_one_error() {
    let e = errs("peers:\n  pp:\n    shards: 2\n    members:\n      pb: { address: \"10.0.0.2:1\", shard: 3 }\nsites:\n  a.com:\n    to: a:1\n");
    assert_eq!(e.len(), 1, "{e:?}");
}

/// The address of this machine is a port that is opened, like all others.
#[test]
fn the_port_of_the_local_member_is_no_other_listener_s() {
    let text = |tables: &str, more: &str| format!("{PEERS}{tables}{more}sites:\n  a.com:\n    to: a:1\n");
    let table = "stick_tables:\n  t: { type: ip, size: 1k, peers: pp }\n";
    let taken = [
        "listen: { http: \"127.0.0.1:10000\" }\n",
        "listen: { admin: \":10000\" }\n",
        "tcp:\n  - { listen: \"127.0.0.1:10000\", to: \"b:1\" }\n",
        "log_forwards:\n  f: { bind: \"127.0.0.1:10000\", log: [\"stdout local0\"] }\n",
    ];
    for more in taken {
        let e = errs(&text(table, more));
        assert!(e.len() == 1 && e[0].starts_with("config.yaml:5:1: порт 10000 уже занят"), "{more}: {e:?}");
        // A section that no table names opens nothing.
        assert_eq!(errs(&text("", more)), [""; 0]);
    }
    // The other members are on other machines.
    assert_eq!(errs(&text(table, "listen: { http: \"10.0.0.2:10000\" }\n")), [""; 0]);
    let twice = format!("{}  qq:\n    localpeer: pa\n    members:\n      pa: {{ address: \":10000\" }}\nstick_tables:\n  t: {{ type: ip, size: 1k, peers: pp }}\n  u: {{ type: ip, size: 1k, peers: qq }}\nsites:\n  a.com:\n    to: a:1\n", PEERS);
    assert!(errs(&twice).iter().any(|e| e.contains("порт 10000 уже занят")), "{:?}", errs(&twice));
}

#[test]
fn a_table_says_how_it_names_servers_and_in_what_blocks_bytes_go_to_peers() {
    let table = |keys: &str| format!("stick_tables:\n  t: {{ type: ip, size: 1k{keys} }}\nsites:\n  a.com:\n    to: a:1\n");
    let of = |keys: &str| {
        let t = load(&table(keys)).stick_tables[0].clone();
        (t.brates_factor, t.servers_by_address)
    };
    assert_eq!((of(""), of(", srvkey: name")), ((1, false), (1, false)));
    assert_eq!(of(", brates_factor: 1024, srvkey: addr"), (1024, true));
    for (keys, word) in [(", brates_factor: 0", "1024"), (", brates_factor: 1025", "1024"), (", srvkey: id", "srvkey")] {
        let e = errs(&table(keys));
        assert!(e.iter().any(|m| m.contains(word)), "{keys}: {e:?}");
    }
}
