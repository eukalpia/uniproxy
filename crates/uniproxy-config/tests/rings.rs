//! The `rings` block: buffers of the log, their servers, and the `ring@` targets that name them.

use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;
use uniproxy_syslog::Format;

/// Adds a site when the source has none: a configuration needs one.
fn with_site(src: &str) -> String {
    if src.contains("sites:") { src.to_string() } else { format!("{src}{SITE}") }
}

fn load(src: &str) -> Config {
    match from_yaml(&with_site(src), "config.yaml") {
        Ok(c) => c,
        Err(list) => {
            let lines: Vec<String> = list.iter().map(|e| e.to_string()).collect();
            panic!("expected Ok, got errors:\n{}", lines.join("\n"));
        }
    }
}

fn errs(src: &str) -> Vec<String> {
    match from_yaml(&with_site(src), "config.yaml") {
        Ok(_) => Vec::new(),
        Err(list) => list.iter().map(|e| e.to_string()).collect(),
    }
}

const SITE: &str = "sites:\n  a.com:\n    to: a:1\n";

#[test]
fn a_ring_takes_every_key_it_has_in_haproxy() {
    let c = load(
        "rings:\n  events:\n    description: \"My local buffer\"\n    format: rfc5424\n    maxlen: 1200b\n    size: 32764b\n    timeouts: { connect: 5s, server: 10s }\n    servers:\n      syslog1:\n        address: 127.0.0.1:6514\n        log_proto: octet-count\n",
    );
    let r = &c.rings[0];
    assert_eq!(r.name, "events");
    assert_eq!(r.description, "My local buffer");
    assert_eq!(r.format, Some(Format::Rfc5424));
    assert_eq!(r.maxlen, Some(1200));
    assert_eq!(r.size, 32764);
    assert_eq!((r.connect, r.server), (Duration::from_secs(5), Duration::from_secs(10)));
    assert_eq!(r.servers[0].name, "syslog1");
    assert_eq!(r.servers[0].server.addr(), Some("127.0.0.1:6514".parse::<SocketAddr>().unwrap()));
    assert_eq!(r.servers[0].proto, LogProto::OctetCount);
}

#[test]
fn a_ring_without_keys_has_haproxy_defaults() {
    let c = load("rings:\n  plain: {}\n");
    let r = &c.rings[0];
    assert_eq!(r.description, "plain");
    assert_eq!(r.format, None);
    assert_eq!(r.maxlen, None);
    assert_eq!(r.size, RingDef::DEFAULT_SIZE);
    assert_eq!((r.connect, r.server), (Duration::from_secs(1), Duration::from_secs(5)));
    assert!(r.servers.is_empty());
}

#[test]
fn a_format_that_is_not_a_ring_format_is_an_error() {
    let e = errs("rings:\n  r:\n    format: json\n");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("недопустимый формат \"json\""), "{e:?}");
}

#[test]
fn maxlen_outside_the_line_bounds_is_an_error() {
    let e = errs("rings:\n  r:\n    maxlen: 10b\n");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].starts_with("config.yaml:3:"), "{e:?}");
}

#[test]
fn a_server_needs_a_tcp_address() {
    let e = errs("rings:\n  r:\n    servers:\n      s:\n        address: \"not an address\"\n");
    assert_eq!(e.len(), 1, "{e:?}");
}

#[test]
fn a_server_without_an_address_is_an_error() {
    let e = errs("rings:\n  r:\n    servers:\n      s:\n        log_proto: legacy\n");
    assert!(e.iter().any(|m| m.contains("обязательный ключ \"address\"")), "{e:?}");
}

#[test]
fn an_unknown_log_proto_is_an_error() {
    let e = errs("rings:\n  r:\n    servers:\n      s:\n        address: 127.0.0.1:6514\n        log_proto: tls\n");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("неизвестный log_proto \"tls\""), "{e:?}");
}

#[test]
fn a_backing_file_is_not_a_key_of_a_ring_here() {
    let e = errs("rings:\n  r:\n    backing-file: /tmp/x\n");
    assert_eq!(e.len(), 1, "{e:?}");
}

#[test]
fn a_ring_target_of_a_site_must_be_declared() {
    let src = "rings:\n  events: {}\nsites:\n  a.com:\n    to: a:1\n    log:\n      targets: [\"ring@other local0\"]\n";
    let e = errs(src);
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("буфер ring \"other\" не объявлен"), "{e:?}");
}

#[test]
fn a_ring_target_of_a_site_that_is_declared_is_kept() {
    let src = "rings:\n  events: {}\nsites:\n  a.com:\n    to: a:1\n    log:\n      targets: [\"ring@events local0\"]\n";
    let c = load(src);
    assert_eq!(c.sites[0].log.as_ref().unwrap().targets[0].text, "ring@events local0");
}

#[test]
fn a_ring_name_with_a_space_is_an_error() {
    let e = errs("rings:\n  \"my ring\": {}\n");
    assert_eq!(e.len(), 1, "{e:?}");
}

#[test]
fn a_size_that_holds_no_line_is_an_error() {
    assert!(errs("rings:\n  r:\n    size: 1k\n").is_empty());
    let e = errs("rings:\n  r:\n    size: 1023b\n");
    assert_eq!(e.len(), 1, "{e:?}");
}
