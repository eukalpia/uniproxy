//! Unix-сокеты: адреса, права на файл и то, чего у них нет.

use uniproxy_config::from_yaml;
use uniproxy_config::model::{Address, Config, ListenOptions, ListenerNames};

fn load(src: &str) -> Config {
    from_yaml(src, "c.yaml").unwrap_or_else(|e| panic!("{e:?}\n{src}"))
}

fn refused(src: &str) -> String {
    let errors = from_yaml(src, "c.yaml").expect_err(src);
    assert_eq!(errors.len(), 1, "{errors:?}\n{src}");
    errors[0].to_string()
}

fn site(listen: &str, route: &str) -> String {
    format!("listen: {{ http: {listen}, https: off }}\nsites:\n  a.test:\n    to: [\"unix:/run/app.sock\"]\n{route}")
}

#[test]
fn a_listener_and_a_server_have_the_address_as_it_is_written() {
    for addr in ["unix:/run/uniproxy.sock", "abns:up", "abnsz:up"] {
        let c = load(&site(&format!("\"{addr}\""), ""));
        assert!(matches!(&c.listen.http, Some(a @ Address::Unix(_)) if a.to_string() == addr), "{:?}", c.listen.http);
        assert_eq!(c.listen.http_opts, ListenOptions { names: ListenerNames { id: 1, ..Default::default() }, ..Default::default() });
    }
}

#[test]
fn the_file_has_rights_and_an_owner() {
    for (mode, bits) in [("660", 0o660), ("\"0600\"", 0o600), ("\"000\"", 0)] {
        let c = load(&site(&format!("{{ address: \"unix:/run/u.sock\", mode: {mode}, user: www, group: 33, backlog: 64 }}"), ""));
        let o = &c.listen.http_opts;
        assert_eq!((o.mode, o.user.as_deref(), o.group.as_deref(), o.backlog), (Some(bits), Some("www"), Some("33"), Some(64)));
    }
    for mode in ["66", "888", "1777", "\"+66\"", "rw"] {
        let e = refused(&site(&format!("{{ address: \"unix:/run/u.sock\", mode: {mode} }}"), ""));
        assert!(e.contains("три восьмеричные цифры"), "{mode}: {e}");
    }
    let e = refused(&site("{ address: \"unix:/run/u.sock\", user: \"a b\" }", ""));
    assert!(e.contains("неверное имя"), "{e}");
}

/// A key that would do nothing is an error.
#[test]
fn a_socket_takes_only_the_options_that_it_has() {
    for (address, option, name) in [
        ("unix:/run/u.sock", "tfo: true", "tfo"),
        ("unix:/run/u.sock", "keepalive: true", "keepalive"),
        ("unix:/run/u.sock", "v6only: true", "v6only"),
        ("abns:u", "mode: 600", "mode"),
        ("abns:u", "interface: eth0", "interface"),
        (":80", "mode: 600", "mode"),
        ("127.0.0.1:80", "user: www", "user"),
    ] {
        let e = refused(&site(&format!("{{ address: \"{address}\", {option} }}"), ""));
        assert!(e.contains(&format!("у сокета {address} нет параметра {name}")), "{e}");
    }
}

#[test]
fn one_socket_is_not_for_two() {
    let tcp = |at: &str| site("\"unix:/run/u.sock\"", "") + &format!("tcp:\n  - listen: \"{at}\"\n    to: \"unix:/run/db.sock\"\n");
    let e = refused(&tcp("unix:/run/u.sock"));
    assert!(e.contains("сокет unix:/run/u.sock уже занят"), "{e}");
    load(&tcp("unix:/run/other.sock"));
}

#[test]
fn a_check_elsewhere_needs_the_whole_address() {
    load(&site(":80", "    health: { path: /up }\n"));
    load(&site(":80", "    health: { path: /up, port: 8080, addr: 127.0.0.1 }\n"));
    let e = refused(&site(":80", "    health: { path: /up, port: 8080 }\n"));
    assert!(e.contains("unix:/run/app.sock") && e.contains("нужны и addr, и port"), "{e}");
    let e = refused(&site(":80", "    health: { path: /up, agent: { port: 9000 } }\n"));
    assert!(e.contains("health.agent"), "{e}");
    let own = |check: &str| site(":80", "").replace("[\"unix:/run/app.sock\"]", &format!("[{{ addr: \"unix:/run/app.sock\", check: {check} }}]"));
    load(&own("{ port: 80, addr: 127.0.0.1 }"));
    assert!(refused(&own("{ addr: 127.0.0.1 }")).contains("нужны и addr, и port"));
}

#[test]
fn whoever_comes_through_the_socket_can_be_trusted() {
    let at = |a: &str| a.parse().unwrap();
    let c = load(&(site(":80", "") + "trusted_proxies: [10.0.0.0/8, unix]\n"));
    assert!(c.trusted_proxies.has(at("unix:/run/u.sock")) && c.trusted_proxies.has(at("10.0.0.1:1")));
    let c = load(&(site(":80", "") + "trusted_proxies: [10.0.0.0/8]\n"));
    assert!(!c.trusted_proxies.has(at("unix:/run/u.sock")) && !c.trusted_proxies.has(at("192.0.2.1:1")));
}
