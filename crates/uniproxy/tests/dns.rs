//! The binary with its own DNS servers: from `dns` in the configuration to the server that answers.

use crate::support;

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::name_server::{NameServer, Zone, a, srv};
use support::master::Master;
use support::{api, free_port, start, write_config};

/// Says `text` to whoever connects.
fn greeter(text: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = s.write_all(text.as_bytes());
        }
    });
    addr
}

/// Who answers on `port`; empty if nobody does.
fn greeting(port: u16) -> String {
    let mut said = String::new();
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = s.read_to_string(&mut said);
    }
    said
}

/// Waits until ten connections in a row are answered by exactly these servers.
fn wait_for(port: u16, servers: &[&str]) {
    let want: HashSet<String> = servers.iter().map(|s| s.to_string()).collect();
    let started = Instant::now();
    loop {
        let got: HashSet<String> = (0..10).map(|_| greeting(port)).collect();
        if got == want {
            return;
        }
        assert!(started.elapsed() < Duration::from_secs(15), "wanted {want:?}, got {got:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn config(name: &str, dns: &NameServer, to: &str) -> (std::path::PathBuf, u16) {
    let port = free_port();
    let text = format!(
        "dns: {{servers: \"{}\", every: 100ms}}\ntcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [{to}]\n    health: off\n",
        dns.addr
    );
    (write_config(name, &text), port)
}

#[test]
fn servers_come_and_go_with_the_srv_records() {
    let (one, two) = (greeter("one"), greeter("two"));
    let (first, second) = (srv(1, one.port(), "n1.test"), srv(1, two.port(), "n2.test"));
    let dns = NameServer::start(Zone::from([
        ("_app._tcp.test", vec![first.clone()]),
        ("n1.test", vec![a([127, 0, 0, 1])]),
        ("n2.test", vec![a([127, 0, 0, 1])]),
    ]));
    let (file, port) = config("srv", &dns, "_app._tcp.test");
    let _running = start(&file);
    wait_for(port, &["one"]);
    dns.set("_app._tcp.test", vec![first, second.clone()]);
    wait_for(port, &["one", "two"]);
    dns.set("_app._tcp.test", vec![second]);
    wait_for(port, &["two"]);
}

/// Each new worker has to find its servers first; until then the one before it serves.
#[test]
fn nobody_is_turned_away_while_a_reload_looks_names_up() {
    let one = greeter("one");
    let dns = NameServer::start(Zone::from([("app.test", vec![a([127, 0, 0, 1])])]));
    let (file, port) = config("reload-names", &dns, &format!("\"app.test:{}\"", one.port()));
    let m = Master::start(&file);
    wait_for(port, &["one"]);
    let over = AtomicBool::new(false);
    std::thread::scope(|s| {
        let client = s.spawn(|| {
            let (mut served, began) = (0, Instant::now());
            while !over.load(Ordering::Relaxed) && began.elapsed() < Duration::from_secs(60) {
                assert_eq!(greeting(port), "one", "after {served}");
                served += 1;
            }
            served
        });
        (0..3).for_each(|_| m.reload());
        over.store(true, Ordering::Relaxed);
        assert!(client.join().unwrap() > 10);
    });
}

#[test]
fn places_without_an_address_get_no_requests() {
    let one = greeter("one");
    let dns = NameServer::start(Zone::from([("app.test", vec![a([127, 0, 0, 1])])]));
    let (file, port) = config("replicas", &dns, &format!("{{addr: \"app.test:{}\", replicas: 5}}", one.port()));
    let _running = start(&file);
    wait_for(port, &["one"]);
}

#[test]
fn localhost_is_this_machine_whatever_the_dns_servers_say() {
    let one = greeter("one");
    let dns = NameServer::start(Zone::from([("localhost", vec![a([192, 0, 2, 1])])]));
    let (file, port) = config("localhost", &dns, &format!("\"localhost:{}\"", one.port()));
    let _running = start(&file);
    wait_for(port, &["one"]);
    assert!(dns.ports().is_empty(), "the DNS server was asked");
}

#[test]
fn the_runtime_api_shows_how_the_dns_servers_do() {
    let dns = NameServer::start(Zone::from([("app.test", vec![a([127, 0, 0, 1])])]));
    let (http, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{http}\", https: off, admin: \"127.0.0.1:{admin}\"}}\n\
         dns: {{zones: {{test: {{servers: \"{}\"}}}}}}\nsites:\n  a.example:\n    to: app.test:81\n    health: off\n",
        dns.addr
    );
    let _running = start(&write_config("show-resolvers", &text));
    let said = api(admin, "", "show resolvers");
    let (section, server) = ("Resolvers section test\n", format!(" nameserver {}:\n", dns.addr));
    assert!(said.contains(section) && said.contains(&server) && said.contains("  valid:        1\n"), "{said}");
}
