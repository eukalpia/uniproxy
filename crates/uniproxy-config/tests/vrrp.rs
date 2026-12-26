//! `vrrp`: addresses that several machines share. What a section takes, and what is refused where.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

/// A configuration with these lines in the section `web`.
fn text(section: &str) -> String {
    let lines: String = section.lines().map(|line| format!("    {}\n", line.trim())).collect();
    format!("vrrp:\n  web:\n{lines}sites:\n  a.com:\n    to: a:1\n")
}

fn load(section: &str) -> VrrpDef {
    match from_yaml(&text(section), "c.yaml") {
        Ok(c) => c.vrrp[0].clone(),
        Err(list) => panic!("{list:?}"),
    }
}

fn errors_of(src: &str) -> Vec<String> {
    from_yaml(src, "c.yaml").err().unwrap_or_default().iter().map(|e| e.to_string()).collect()
}

/// The only error of a section.
fn error(section: &str) -> String {
    let mut all = errors_of(&text(section));
    assert_eq!(all.len(), 1, "{section}: {all:?}");
    all.remove(0)
}

const LEAST: &str = "interface: eth0\nid: 51\naddresses: [\"10.0.0.100/24\"]";

#[test]
fn three_keys_are_enough() {
    let v = load(LEAST);
    assert_eq!((v.name.as_str(), v.interface.as_str(), v.id, v.priority), ("web", "eth0", 51, 100));
    assert_eq!(v.addresses, [Net { addr: "10.0.0.100".parse().unwrap(), prefix: 24 }]);
    assert_eq!((v.every, v.down_after, v.preempt_delay), (Duration::from_secs(1), Duration::from_secs(3), Duration::ZERO));
    assert!(v.preempt && v.peers.is_empty() && !v.is_v6());
}

#[test]
fn every_key_is_taken() {
    let v = load("interface: bond0.100\nid: 255\npriority: 254\naddresses: [\"2001:db8::100/64\", \"fe80::64/64\", \"2001:db8::101\"]\nevery: 250ms\npreempt: true\npreempt_delay: 1m\npeers: [\"fe80::2\", \"fe80::3\"]\ndown_after: 500ms");
    assert_eq!((v.interface.as_str(), v.id, v.priority), ("bond0.100", 255, 254));
    let addresses: Vec<String> = v.addresses.iter().map(|a| format!("{}/{}", a.addr, a.prefix)).collect();
    assert_eq!(addresses, ["fe80::64/64", "2001:db8::100/64", "2001:db8::101/128"], "the link-local one is the first in the packets");
    assert_eq!((v.every, v.preempt_delay, v.down_after), (Duration::from_millis(250), Duration::from_secs(60), Duration::from_millis(500)));
    assert_eq!(v.peers.len(), 2);
    assert!(!load(&format!("{LEAST}\npreempt: false")).preempt);
}

#[test]
fn without_vrrp_there_is_none() {
    assert!(from_yaml("sites:\n  a.com:\n    to: a:1\n", "c.yaml").unwrap().vrrp.is_empty());
}

#[test]
fn what_is_missing_or_unknown_is_named() {
    for key in ["interface", "id", "addresses"] {
        let without: Vec<&str> = LEAST.lines().filter(|line| !line.starts_with(key)).collect();
        let e = error(&without.join("\n"));
        assert!(e.contains(&format!("обязательный ключ \"{key}\" отсутствует")), "{e}");
    }
    let e = error(&format!("{LEAST}\npriorty: 5"));
    assert!(e.starts_with("c.yaml:6:5: ") && e.contains("\"priority\"?"), "{e}");
}

#[test]
fn numbers_that_the_protocol_cannot_say_are_refused_at_their_place() {
    for bad in ["0", "256", "-1", "5.5", "1000000000000"] {
        let e = error(&format!("interface: eth0\nid: {bad}\naddresses: [\"10.0.0.100/24\"]"));
        assert!(e.starts_with("c.yaml:4:9: "), "{e}");
        let e = error(&format!("{LEAST}\npriority: {bad}"));
        assert!(e.starts_with("c.yaml:6:15: "), "{e}");
    }
    for good in ["10ms", "1010ms", "40950ms", "40s"] {
        load(&format!("{LEAST}\nevery: {good}"));
    }
    for bad in ["5ms", "15ms", "1001ms", "40960ms", "41s", "1m", "0s", "1"] {
        let e = error(&format!("{LEAST}\nevery: {bad}"));
        assert!(e.starts_with("c.yaml:6:12: "), "{e}");
    }
    assert!(error(&format!("{LEAST}\nevery: 5ms")).contains("от 10ms до 40950ms, шаг 10ms"));
    assert!(error(&format!("{LEAST}\ndown_after: 2h")).contains("не больше 1h"));
    assert!(error(&format!("{LEAST}\npreempt_delay: 2h")).contains("не больше 1h"));
}

#[test]
fn an_address_is_one_that_a_machine_can_have() {
    let with = |address: &str| format!("interface: eth0\nid: 51\naddresses: [\"{address}\"]");
    for good in ["10.0.0.100", "10.0.0.100/32", "192.0.2.1/1", "2001:db8::1/128"] {
        load(&with(good));
    }
    for bad in ["", "eth0", "10.0.0.100/33", "10.0.0.100/0", "10.0.0.100/", "10.0.0.100/+24", "10.0.0.100:80", "0.0.0.0/24", "127.0.0.1/8", "224.0.0.18/24", "255.255.255.255/32", "::/64", "::1/128", "ff02::12/64", "::ffff:10.0.0.1/128", "fe80::1/129"] {
        let e = error(&with(bad));
        assert!(e.starts_with("c.yaml:5:17: "), "{bad}: {e}");
    }
    let e = error("interface: eth0\nid: 51\naddresses: []");
    assert!(e.contains("пуст"), "{e}");
    let many: Vec<String> = (1..=65).map(|n| format!("\"10.0.0.{n}/24\"")).collect();
    let e = error(&format!("interface: eth0\nid: 51\naddresses: [{}]", many.join(", ")));
    assert!(e.contains("больше 64"), "{e}");
}

#[test]
fn a_section_has_one_family() {
    let e = error("interface: eth0\nid: 51\naddresses: [\"10.0.0.100/24\", \"2001:db8::100/64\"]");
    assert!(e.starts_with("c.yaml:5:34: ") && e.contains("либо IPv4, либо IPv6"), "{e}");
    let e = error(&format!("{LEAST}\npeers: [\"fe80::1\"]"));
    assert!(e.starts_with("c.yaml:6:13: ") && e.contains("разного вида"), "{e}");
}

#[test]
fn an_interface_has_a_name_that_the_system_can_have() {
    for bad in ["\"\"", "a-name-that-is-too-long", "\"et h0\"", "../eth0", "\"eth0:1\"", "\"eth0\\n\""] {
        let e = error(&format!("interface: {bad}\nid: 51\naddresses: [\"10.0.0.100/24\"]"));
        assert!(e.starts_with("c.yaml:3:16: ") && e.contains("имя интерфейса"), "{e}");
    }
}

#[test]
fn peers_are_other_machines() {
    for (bad, why) in [("10.0.0.100", "общий адрес"), ("0.0.0.0", "не адрес"), ("node2", "не адрес"), ("10.0.0.2/24", "не адрес")] {
        let e = error(&format!("{LEAST}\npeers: [\"{bad}\"]"));
        assert!(e.starts_with("c.yaml:6:13: ") && e.contains(why), "{e}");
    }
    let of_v6 = |peers: &str| format!("interface: eth0\nid: 51\naddresses: [\"2001:db8::100/64\"]\npeers: [{peers}]");
    for global in ["\"2001:db8::2\"", "\"fe80::2\", \"fd00::3\""] {
        assert!(error(&of_v6(global)).contains("link-local"), "{global}");
    }
    assert_eq!(load(&of_v6("\"fe80::2\", \"fe80::3\"")).peers.len(), 2);
    let e = error(&format!("{LEAST}\npeers: [10.0.0.2, 10.0.0.2]"));
    assert!(e.starts_with("c.yaml:6:23: ") && e.contains("дважды"), "{e}");
}

#[test]
fn keys_that_exclude_each_other_are_an_error() {
    let e = error(&format!("{LEAST}\npreempt: false\npreempt_delay: 5s"));
    assert!(e.starts_with("c.yaml:7:5: "), "{e}");
    let e = error(&format!("{LEAST}\npreempt: false\npriority: 255"));
    assert!(e.starts_with("c.yaml:6:14: ") && e.contains("255"), "{e}");
}

/// Two sections, of which the first is always the same.
fn two(second: &str) -> String {
    let first = "interface: eth0, id: 51, addresses: [\"10.0.0.100/24\"]";
    format!("vrrp:\n  web: {{ {first} }}\n  api: {{ {second} }}\nsites:\n  a.com:\n    to: a:1\n")
}

#[test]
fn sections_do_not_share_an_id_or_an_address() {
    for good in [
        "interface: eth0, id: 52, addresses: [\"10.0.0.101/24\"]",
        "interface: eth1, id: 51, addresses: [\"10.0.0.101/24\"]",
        // Each family has ids of its own.
        "interface: eth0, id: 51, addresses: [\"2001:db8::100/64\"]",
    ] {
        assert_eq!(errors_of(&two(good)), Vec::<String>::new(), "{good}");
    }
    let e = errors_of(&two("interface: eth0, id: 51, addresses: [\"10.0.0.101/24\"]"));
    assert_eq!(e, ["c.yaml:3:31: id 51 на интерфейсе eth0 уже занят секцией \"web\" — первое объявление: 2:31"]);
    let e = errors_of(&two("interface: eth1, id: 52, addresses: [\"10.0.0.101/24\", \"10.0.0.100/32\"]"));
    assert_eq!(e, ["c.yaml:3:64: адрес 10.0.0.100 уже есть в vrrp — первое объявление: 2:47"]);
    let e = error("interface: eth0\nid: 51\naddresses: [\"10.0.0.100/24\", \"10.0.0.100/24\"]");
    assert!(e.contains("уже есть в vrrp"), "{e}");
    let e = errors_of("vrrp:\n  web/1: { interface: eth0, id: 51, addresses: [\"10.0.0.100/24\"] }\nsites:\n  a.com:\n    to: a:1\n");
    assert!(e[0].contains("неверное имя секции vrrp"), "{e:?}");
}
