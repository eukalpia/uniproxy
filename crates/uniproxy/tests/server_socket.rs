//! `server_socket`: where the connections to the servers come from, and what of the rights of root
//! that needs.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::Command;

use uniproxy_io::connect::may_be_foreign;

use crate::support::{BIN, api, connect, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// An HTTP server that says where each connection comes from.
fn says_from_where() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        while let Ok((mut s, from)) = l.accept() {
            let from = from.to_string();
            let mut head = [0; 2048];
            if matches!(s.read(&mut head), Ok(n) if n > 0) {
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{from}", from.len()).as_bytes());
            }
        }
    });
    port
}

/// Where the server sees a request to `port` come from, that has these header lines.
fn seen(port: u16, fields: &str) -> SocketAddr {
    let mut s = connect(port);
    s.write_all(format!("GET / HTTP/1.1\r\nHost: a.test\r\n{fields}Connection: close\r\n\r\n").as_bytes()).unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    said.rsplit("\r\n\r\n").next().unwrap().parse().unwrap_or_else(|_| panic!("{said}"))
}

/// What the program says when it does not start, or when it does not like the configuration.
fn refused(config: &std::path::Path, arg: &str) -> Option<String> {
    let out = Command::new(BIN).arg("-c").arg(config).args([arg, "--threads", "1"]).output().unwrap();
    (!out.status.success()).then(|| String::from_utf8_lossy(&out.stderr).into_owned())
}

/// Of a route, of one of its servers, of a TCP listener, and of a server that comes later.
#[test]
fn each_server_is_reached_from_the_source_that_is_said() {
    let (http, tcp, admin) = (free_port(), free_port(), free_port());
    let [route, own, listener, later] = [(); 4].map(|()| free_port());
    let [a, b, c, d] = [(); 4].map(|()| says_from_where());
    let config = write_config("server-socket", &format!(
        "listen: {{http: \"127.0.0.1:{http}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nsites:\n  a.test:\n    tls: off\n    \
         routes:\n      - name: app\n        path: \"/*\"\n        health: off\n        server_socket: {{source: \"127.0.0.1:{route}\", keepalive: true}}\n        \
         to:\n          - \"127.0.0.1:{a}\"\n          - {{addr: \"127.0.0.1:{b}\", socket: {{source: \"127.0.0.1:{own}\"}}}}\n\
         tcp:\n  - listen: \"127.0.0.1:{tcp}\"\n    to: \"127.0.0.1:{c}\"\n    health: off\n    server_socket: {{source: \"127.0.0.1:{listener}\"}}\n"
    ));
    let _running = start(&config);
    let mut ports = [seen(http, "").port(), seen(http, "").port()];
    ports.sort_unstable();
    let mut want = [route, own];
    want.sort_unstable();
    assert_eq!(ports, want);
    assert_eq!(seen(tcp, "").port(), listener);

    let said = api(admin, TOKEN, &format!("add server app/late 127.0.0.1:{d} source 127.0.0.1:{later} tfo"));
    let taken = if cfg!(target_os = "linux") { "New server registered." } else { "not supported" };
    assert!(said.contains(taken), "{said}");
    let said = api(admin, TOKEN, &format!("add server app/late2 127.0.0.1:{d} source 127.0.0.1:{later}"));
    assert!(said.contains("New server registered."), "{said}");
    api(admin, TOKEN, "enable server app/late2");
    // Each thread goes round on its own.
    assert!((0..40).any(|_| seen_or_none(http) == Some(later)), "the new server was not reached from {later}");
    let said = api(admin, TOKEN, &format!("add server app/far 127.0.0.1:{d} source 192.0.2.1"));
    assert!(said.contains("cannot connect from 192.0.2.1"), "{said}");
}

/// The port that the server saw, if one answered: the ports of the others may still be in use.
fn seen_or_none(port: u16) -> Option<u16> {
    let mut s = connect(port);
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    Some(said.rsplit("\r\n\r\n").next()?.parse::<SocketAddr>().ok()?.port())
}

/// A site or a listener with this `server_socket`.
fn with(name: &str, tcp: bool, block: &str) -> std::path::PathBuf {
    let to = "to: \"127.0.0.1:1\"";
    let text = match tcp {
        true => format!("tcp:\n  - listen: \"127.0.0.1:{}\"\n    {to}\n    server_socket: {{{block}}}\n", free_port()),
        false => format!("listen: {{http: \"127.0.0.1:{}\", https: off}}\nsites:\n  a.test: {{{to}, tls: off, server_socket: {{{block}}}}}\n", free_port()),
    };
    write_config(name, &text)
}

#[test]
fn a_source_that_is_not_ours_is_an_error_that_says_whose_it_is() {
    for (tcp, whose) in [(false, "a.test: server_socket"), (true, "tcp listener 1: server_socket")] {
        let e = refused(&with("source-not-ours", tcp, "source: 192.0.2.1"), "--check").expect("an error");
        assert!(e.contains(whose) && e.contains("cannot connect from 192.0.2.1"), "{e}");
    }
}

/// A process that may not do it would refuse every client.
#[test]
fn without_the_right_to_the_address_of_the_client_there_is_no_start() {
    let Err(why) = may_be_foreign() else { return }; // as root
    for tcp in [false, true] {
        let config = with("no-right", tcp, "transparent: clientip");
        // The file may be meant for a process that has the right, but not for another system.
        let known = why.kind() == std::io::ErrorKind::PermissionDenied;
        assert_eq!(refused(&config, "--check").is_none(), known);
        let e = refused(&config, "--no-supervisor").expect("no start");
        assert!(e.contains("server_socket.transparent") && (!known || e.contains("needs CAP_NET_RAW")), "{e}");
    }
}

/// The process keeps this right when it becomes another user, and the server sees its clients.
#[cfg(target_os = "linux")]
#[test]
fn as_root_a_worker_that_dropped_root_connects_as_its_clients() {
    if uniproxy_io::effective_uid() != 0 || may_be_foreign().is_err() {
        eprintln!("not root: skipped");
        return;
    }
    let (http, tcp) = (free_port(), free_port());
    let (a, b) = (says_from_where(), says_from_where());
    let config = write_config("as-client", &format!(
        "run: {{user: nobody}}\nlisten: {{http: {{address: \"127.0.0.1:{http}\"}}, https: off}}\nsites:\n  a.test:\n    tls: off\n    to: \"127.0.0.1:{a}\"\n    \
         server_socket: {{transparent: \"%[req.hdr_ip(x-real-ip)]\"}}\n\
         tcp:\n  - listen: \"127.0.0.1:{tcp}\"\n    accept_proxy: true\n    to: \"127.0.0.1:{b}\"\n    server_socket: {{transparent: client}}\n"
    ));
    let _running = start(&config);
    for ip in ["127.0.0.2", "127.0.0.3"] {
        assert_eq!(seen(http, &format!("X-Real-IP: {ip}\r\n")).ip().to_string(), ip);
    }
    let mut s = connect(tcp);
    // A port that only root may take.
    s.write_all(b"PROXY TCP4 127.0.0.4 127.0.0.1 999 80\r\nGET / HTTP/1.1\r\n\r\n").unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    assert!(said.ends_with("127.0.0.4:999"), "{said}");
}
