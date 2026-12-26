//! `add server`, `del server` and `purge server` of the runtime API.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use crate::support::{Proc, api, connect, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// An HTTP server that says `name` to every request.
fn says(name: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                let mut head = [0; 2048];
                while matches!(s.read(&mut head), Ok(n) if n > 0) {
                    let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{name}", name.len()).as_bytes());
                }
            });
        }
    });
    port
}

/// Sends back what it gets.
fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                let mut from = s.try_clone().unwrap();
                let _ = std::io::copy(&mut from, &mut s);
            });
        }
    });
    port
}

/// Who answers 40 requests, on connections of their own: both threads of the proxy get some.
fn who(port: u16) -> BTreeSet<String> {
    let ask = |_| {
        let mut s = connect(port);
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
        let mut said = String::new();
        s.read_to_string(&mut said).unwrap();
        said.split_once("\r\n\r\n").expect("a head").1.to_owned()
    };
    (0..40).map(ask).collect()
}

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

struct Site {
    port: u16,
    admin: u16,
    _running: Proc,
}

impl Site {
    /// A route `app` with the server `a`, and these other lines of its own.
    fn new(name: &str, server: u16, more: &str) -> Site {
        let (port, admin) = (free_port(), free_port());
        let text = format!(
            "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nsites:\n  \"*\":\n    tls: off\n    \
             routes:\n      - name: app\n        path: \"/*\"\n        to: [{{addr: \"127.0.0.1:{server}\", name: a}}]\n{more}"
        );
        Site { port, admin, _running: start(&write_config(name, &text)) }
    }

    fn api(&self, command: &str) -> String {
        api(self.admin, TOKEN, command)
    }

    /// Waits until `show servers state` has this for the server: the operational state.
    fn until_state(&self, server: &str, state: &str) {
        let by = Instant::now() + Duration::from_secs(10);
        loop {
            let all = self.api("show servers state app");
            let row = all.lines().find(|l| l.split(' ').nth(3) == Some(server)).unwrap_or_else(|| panic!("no {server} in {all}"));
            if row.split(' ').nth(5) == Some(state) {
                return;
            }
            assert!(Instant::now() < by, "{server} is not {state}: {row}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn a_server_comes_and_goes_while_requests_are_served() {
    let (a, b) = (says("a"), says("b"));
    let site = Site::new("add-server", a, "        health: off\n");
    assert_eq!(who(site.port), names(&["a"]));

    let add = format!("add server app/b 127.0.0.1:{b} weight 1 maxconn 100");
    assert_eq!(api(site.admin, "wrong", &add), "Permission denied\n");
    assert_eq!(site.api(&add), "New server registered.\n");
    assert_eq!(site.api(&add), "Already exists a server with the same name in backend.\n");
    assert_eq!(who(site.port), names(&["a"]), "it waits in maintenance");
    assert_eq!(site.api("enable server app/b"), "");
    assert_eq!(who(site.port), names(&["a", "b"]));

    let stat = site.api("show stat");
    let row = stat.lines().find(|l| l.starts_with("app,b,")).unwrap_or_else(|| panic!("no b in {stat}"));
    assert_ne!(row.split(',').nth(7), Some("0"), "its sessions are counted: {row}");

    assert_eq!(site.api("del server app/b"), "Only servers in maintenance mode can be deleted.\n");
    assert_eq!(site.api("disable server app/b; wait 5s srv-removable app/b; del server app/b"), "Done.\nServer deleted.\n");
    assert_eq!(site.api("del server app/b"), "No such server.\n");
    assert_eq!(who(site.port), names(&["a"]));
    assert!(!site.api("show stat").contains("\napp,b,"));
    assert_eq!(site.api(&add), "New server registered.\n", "the name is free again");
}

#[test]
fn what_cannot_be_added_is_told_and_changes_nothing() {
    let a = says("a");
    let site = Site::new("add-server-refused", a, "        health: off\n        use_server: [\"a if { path /a }\"]\n");
    for (command, told) in [
        ("add server", "Require 'backend/server'."),
        ("add server app", "Require 'backend/server'."),
        ("add server app/", "Require 'backend/server'."),
        ("add server nope/b 127.0.0.1:1", "No such backend."),
        ("add server app/b", "expects <name> and <addr>"),
        ("add server app/b 127.0.0.1:1 resolvers x", "unknown keyword \"resolvers\""),
        ("add server app/b localhost:1", "is a name"),
        ("add server app/b 127.0.0.1:1 track c", "No such server."),
        ("add server app/b 127.0.0.1:1 ssl ca-file /nonexistent.pem", "within the configuration directory"),
        ("add server app/b 127.0.0.1:1 ssl ca-file /dev/zero", "within the configuration directory"),
        ("add server app/b 127.0.0.1:1 ssl ca-file ../escape.pem", "within the configuration directory"),
        ("add server app/b 127.0.0.1:1 ssl sni str(a),map(/etc/passwd)", "not allowed at runtime"),
        ("add server app/b 127.0.0.1:1 ssl sni src,mmdb(/etc/passwd,city)", "not allowed at runtime"),
        ("del server app/b", "No such server."),
        ("del server nope/b", "No such backend."),
        ("disable server app/a; del server app/a", "cannot be removed at runtime due to other configuration elements"),
        ("purge server app/a", "cannot be removed at runtime due to other configuration elements"),
        ("purge all servers app", "0 removed, 0 scheduled, 1 skipped."),
        ("purge all servers", "A backend name is expected."),
    ] {
        let said = site.api(command);
        assert!(said.contains(told), "{command}: {said}");
    }
    assert!(!site.api("show stat").contains("\napp,b,"));
    let help = site.api("add server help");
    assert!(help.lines().any(|l| l == "weight") && help.lines().any(|l| l == "check"), "{help}");
}

/// The checks of a new server are off at first, as in HAProxy, and ask what its route says.
#[test]
fn a_new_server_is_checked_as_its_route_says() {
    let a = says("a");
    let site = Site::new("add-server-check", a, "        health: {path: /up, every: 20ms}\n");
    // A server that takes connections and says nothing passes a TCP check, but not that of the route.
    let mute = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = mute.local_addr().unwrap().port();
    assert_eq!(site.api(&format!("add server app/b 127.0.0.1:{port} check inter 20ms fall 1 rise 1")), "New server registered.\n");
    assert_eq!(site.api("enable server app/b"), "");
    std::thread::sleep(Duration::from_millis(100));
    site.until_state("b", "2");
    assert_eq!(site.api("enable health app/b"), "");
    site.until_state("b", "0");
    assert_eq!(who(site.port), names(&["a"]));

    // One that tracks it has its state.
    assert_eq!(site.api(&format!("add server app/c 127.0.0.1:{a} track b")), "New server registered.\n");
    assert_eq!(site.api("enable server app/c"), "");
    site.until_state("c", "0");
    assert!(site.api("disable server app/b; del server app/b").contains("other configuration elements"), "c needs it");
}

/// The clients of a new server keep it by the cookie of the route.
#[test]
fn a_new_server_gets_a_cookie() {
    let (a, b) = (says("a"), says("b"));
    let site = Site::new("add-server-cookie", a, "        health: off\n        cookie: {name: SRV}\n");
    site.api(&format!("add server app/b 127.0.0.1:{b} cookie second; enable server app/b"));
    for _ in 0..20 {
        let mut s = connect(site.port);
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nCookie: SRV=second\r\nConnection: close\r\n\r\n").unwrap();
        let mut said = String::new();
        s.read_to_string(&mut said).unwrap();
        assert!(said.ends_with("\r\n\r\nb"), "{said}");
    }
}

/// `purge server` does not wait for the connections that are open, and does not cut them.
#[test]
fn a_purged_server_goes_with_its_last_connection() {
    let (port, admin, a, b) = (free_port(), free_port(), echo(), echo());
    let text = format!(
        "listen: {{admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\n\
         tcp:\n  - {{listen: \"127.0.0.1:{port}\", to: [{{addr: \"127.0.0.1:{a}\", name: a}}], health: off}}\n"
    );
    let _running = start(&write_config("purge-server", &text));
    let said = |command: String| api(admin, TOKEN, &command);
    let be = format!("tcp:127.0.0.1:{port}");
    assert_eq!(said(format!("add server {be}/b 127.0.0.1:{b}; enable server {be}/b; disable server {be}/a")), "New server registered.\n");

    let mut open = connect(port);
    let mut speak = |text: &[u8]| {
        open.write_all(text).unwrap();
        let mut back = vec![0; text.len()];
        open.read_exact(&mut back).unwrap();
        assert_eq!(back, text);
    };
    speak(b"one");
    assert_eq!(said(format!("purge server {be}/b")), "Server scheduled for purge.\n");
    speak(b"two");
    assert_eq!(said(format!("wait 100ms srv-unknown {be}/b")), "Wait delay expired.\n");

    // Whoever wants it back has it back.
    assert_eq!(said(format!("enable server {be}/b")), "");
    assert_eq!(said(format!("wait 100ms srv-unknown {be}/b")), "Failed. Server not scheduled for purge.\n");
    assert_eq!(said(format!("purge all servers {be}")), "Servers backend iteration performed: 1 removed, 1 scheduled, 0 skipped.\n");
    speak(b"three");
    drop(open);
    assert_eq!(said(format!("wait 5s srv-unknown {be}/b")), "Done.\n");
}

/// `add server ... id N guid G`: a number that is taken and a guid that is taken are refused, a
/// new one is kept, and the state shows the number it was given.
#[test]
fn a_server_added_with_an_id_and_a_guid_keeps_them() {
    let a = says("a");
    let site = Site::new("add-server-numbers", a, "");
    let taken = site.api(&format!("add server app/b 127.0.0.1:{a} id 1"));
    assert!(taken.contains("custom id 1 already used by server"), "{taken}");
    assert_eq!(site.api(&format!("add server app/c 127.0.0.1:{a} id 7 guid srv-c")), "New server registered.\n");
    let state = site.api("show servers state app");
    assert!(state.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() > 3 && f[1] == "app" && f[2] == "7" && f[3] == "c"
    }), "{state}");
    let again = site.api(&format!("add server app/d 127.0.0.1:{a} guid srv-c"));
    assert!(again.contains("guid 'srv-c' is already used"), "{again}");
    // A guid is free again with the server that had it.
    assert_eq!(site.api("del server app/c"), "Server deleted.\n");
    assert_eq!(site.api(&format!("add server app/d 127.0.0.1:{a} guid srv-c")), "New server registered.\n");
}

/// The number of a backend stands for its name.
#[test]
fn a_server_is_added_to_a_backend_by_its_number() {
    let (a, b) = (says("a"), says("b"));
    let site = Site::new("add-by-number", a, "        id: 7\n");
    let said = site.api(&format!("add server #7/b 127.0.0.1:{b}"));
    assert!(said.contains("New server registered."), "{said}");
    site.api("set server #7/b state ready");
    assert_eq!(who(site.port), names(&["a", "b"]));
    site.api("set server #7/b state maint");
    let said = site.api("wait 5s srv-removable #7/b; del server #7/b");
    assert_eq!(said.trim(), "Done.\nServer deleted.");
}

/// A server that has no name is called by its address, and that may have a `/`, as may the name of a route's backend.
#[test]
fn a_server_without_a_name_is_found_by_its_address_with_a_slash() {
    let (port, stream, admin) = (free_port(), free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nsites:\n  \"*\":\n    tls: off\n    \
         routes:\n      - name: app\n        path: \"/*\"\n        id: 9\n        to: [\"unix:/run/none/a.sock\", \"unix:/run/none/b.sock\"]\n\
         tcp:\n  - listen: \"127.0.0.1:{stream}\"\n    to: [\"127.0.0.1:1\"]\n    routes:\n      - name: own\n        if: \"{{ src 10.0.0.0/8 }}\"\n        to: [\"unix:/run/none/c.sock\"]\n"
    );
    let _running = start(&write_config("unnamed-unix", &text));
    let run = |command: &str| api(admin, TOKEN, command).trim().to_owned();
    let own = format!("tcp:127.0.0.1:{stream}/own/unix:/run/none/c.sock");
    for server in ["app/unix:/run/none/a.sock", "#9/unix:/run/none/b.sock", &own] {
        assert_eq!(run(&format!("set weight {server} 7")), "", "{server}");
        assert_eq!(run(&format!("get weight {server}")), "7 (initial 1)", "{server}");
        assert_eq!(run(&format!("clear counters server {server}")), "Server counters cleared.", "{server}");
        for command in [format!("show sess server {server}"), format!("wait 1ms srv-removable {server}"), format!("del server {server}")] {
            assert!(!run(&command).contains("No such"), "{command}: {}", run(&command));
        }
    }
    assert!(run("wait 1ms srv-unknown app/unix:/run/none/x.sock").starts_with("Done."));
    assert_eq!(run("get weight app/unix:/run/none/x.sock"), "No such server.");
    assert_eq!(run("get weight none/unix:/run/none/a.sock"), "No such backend.");
}
