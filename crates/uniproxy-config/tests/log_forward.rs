//! The `log_forwards` block: what is listened to, where it goes, and the limits of the receiver.

use std::time::Duration;

use uniproxy_config::from_yaml;
use uniproxy_config::model::*;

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

fn with_site(src: &str) -> String {
    format!("{src}sites:\n  a.com:\n    to: a:1\n")
}

#[test]
fn a_forwarder_takes_its_binds_targets_and_options() {
    let c = load(
        "log_forwards:\n  sylog:\n    bind: [\"127.0.0.1:1514\"]\n    dgram_bind: [\"127.0.0.1:1514\"]\n    log: [\"udp@127.0.0.1:10001 local0\"]\n    global: true\n    maxconn: 20\n    timeout_client: 5s\n    assume_rfc6587_ntf: true\n    dont_parse_log: true\n    host: append\n",
    );
    let f = &c.log_forwards[0];
    assert_eq!(f.name, "sylog");
    assert_eq!(f.bind[0].to_string(), "127.0.0.1:1514");
    assert_eq!(f.dgram_bind[0].to_string(), "127.0.0.1:1514");
    assert_eq!(f.targets[0].text, "udp@127.0.0.1:10001 local0");
    assert!(f.global && f.assume_ntf && f.dont_parse);
    assert_eq!((f.maxconn, f.timeout_client), (20, Duration::from_secs(5)));
    assert_eq!(f.host, HostPolicy::Append);
}

#[test]
fn a_forwarder_alone_is_a_configuration() {
    let c = from_yaml("log_forwards:\n  f: { bind: \"unix:/run/log.sock\", dgram_bind: \":514\", global: true }\n", "config.yaml").unwrap();
    assert_eq!(c.log_forwards[0].bind[0].to_string(), "unix:/run/log.sock");
    assert_eq!(c.log_forwards[0].dgram_bind[0], Address::Any { port: 514 });
}

#[test]
fn a_port_is_taken_once_and_udp_has_ports_of_its_own() {
    let two = |a: &str, b: &str| errs(&format!("log_forwards:\n  f: {{ {a}, global: true }}\n  g: {{ {b}, global: true }}\n"));
    assert_eq!(two("bind: \":1514\"", "dgram_bind: \":1514\""), Vec::<String>::new());
    for key in ["bind", "dgram_bind"] {
        let e = two(&format!("{key}: \"127.0.0.1:1514\""), &format!("{key}: \":1514\""));
        assert!(e.len() == 1 && e[0].contains("порт 1514 уже занят"), "{e:?}");
    }
    let e = errs("log_forwards:\n  f: { bind: \":80\", global: true }\n");
    assert!(e.len() == 1 && e[0].contains("порт 80 уже занят"), "{e:?}");
    let e = errs("log_forwards:\n  f: { dgram_bind: \"unix:/dev/log\", global: true }\n");
    assert!(e.len() == 1 && e[0].contains("только UDP"), "{e:?}");
}

#[test]
fn an_unknown_host_policy_is_an_error() {
    let e = errs("log_forwards:\n  f: { dgram_bind: \":514\", global: true, host: mine }\n");
    assert!(e.len() == 1 && e[0].contains("replace, fill, keep, append"), "{e:?}");
}

#[test]
fn a_forwarder_has_defaults() {
    let c = load("log_forwards:\n  f:\n    dgram_bind: [\"127.0.0.1:1514\"]\n    global: true\n");
    let f = &c.log_forwards[0];
    assert_eq!(f.maxconn, LogForwardDef::DEFAULT_MAXCONN);
    assert_eq!(f.timeout_client, LogForwardDef::DEFAULT_TIMEOUT_CLIENT);
    assert!(!f.assume_ntf && !f.dont_parse && f.bind.is_empty());
    assert_eq!(f.host, HostPolicy::Fill);
}

#[test]
fn a_forwarder_without_a_bind_is_an_error() {
    let e = errs("log_forwards:\n  f:\n    log: [\"udp@127.0.0.1:514 local0\"]\n");
    assert!(e.iter().any(|m| m.contains("нет ни bind, ни dgram_bind")), "{e:?}");
}

#[test]
fn a_forwarder_without_a_target_is_an_error() {
    let e = errs("log_forwards:\n  f:\n    bind: [\"127.0.0.1:1514\"]\n");
    assert!(e.iter().any(|m| m.contains("пересылать некуда")), "{e:?}");
}

#[test]
fn an_address_without_a_port_is_an_error() {
    let e = errs("log_forwards:\n  f:\n    bind: [\"127.0.0.1\"]\n    global: true\n");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("неверный адрес"), "{e:?}");
}

#[test]
fn maxconn_outside_its_range_is_an_error() {
    let e = errs("log_forwards:\n  f:\n    bind: [\"127.0.0.1:1514\"]\n    global: true\n    maxconn: 0\n");
    assert_eq!(e.len(), 1, "{e:?}");
}

#[test]
fn a_forwarder_ring_target_must_name_a_declared_ring() {
    let e = errs("log_forwards:\n  f:\n    bind: [\"127.0.0.1:1514\"]\n    log: [\"ring@nope local0\"]\n");
    assert!(e.iter().any(|m| m.contains("буфер ring \"nope\" не объявлен")), "{e:?}");
}
