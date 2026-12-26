//! `server_state` of a route: its servers take their state from a file of their own, read at start
//! (HAProxy `load-server-state-from-file local` with `server-state-file-name`). The real program
//! runs with two HTTP servers; the file puts one of them into maintenance.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

use crate::support::{free_port, start, write_config};

/// An HTTP server that answers with `name`.
fn says(name: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = s;
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = name;
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
            });
        }
    });
    port
}

/// The names of the servers that answer 30 requests to `path`, each on a connection of its own.
fn who(port: u16, path: &str) -> BTreeSet<String> {
    // The proxy starts on its own: wait until it listens.
    let started = std::time::Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() && started.elapsed() < std::time::Duration::from_secs(15) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    (0..30)
        .filter_map(|_| {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
            s.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok()?;
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: m.test\r\nConnection: close\r\n\r\n").as_bytes()).ok()?;
            let mut out = String::new();
            s.read_to_string(&mut out).ok()?;
            out.lines().last().map(str::to_owned)
        })
        .collect()
}

/// A proxy with two routes, `app` and `plain`, over the servers `a` and `b`. `app` takes its state
/// from `file` when it is given.
fn proxy(tag: &str, file: Option<&PathBuf>, a: u16, b: u16) -> (u16, u16, crate::support::Proc) {
    let port = free_port();
    let admin = free_port();
    let state = file.map(|f| format!("server_state: \"{}\"", f.display())).unwrap_or_default();
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\n\
         api: {{token: 0123456789abcdef0123456789abcdef}}\n\
         sites:\n  m.test:\n    tls: off\n    routes:\n\
         \x20     - name: app\n        path: \"/app\"\n        to: [{{addr: \"127.0.0.1:{a}\", name: a}}, {{addr: \"127.0.0.1:{b}\", name: b}}]\n        {state}\n\
         \x20     - name: plain\n        path: \"/*\"\n        to: [{{addr: \"127.0.0.1:{a}\", name: a}}, {{addr: \"127.0.0.1:{b}\", name: b}}]\n"
    );
    let running = start(&write_config(&format!("route-state-{tag}"), &text));
    (port, admin, running)
}

#[test]
fn a_route_with_a_state_file_takes_the_state_of_its_servers_from_it() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("route-state-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = (says("a"), says("b"));
    let file = dir.join("app.state");
    // Server `a` is in maintenance (srv_admin_state 1) in the file of the backend `app`.
    let text = "1\n# be_id be_name srv_id srv_name srv_addr srv_op_state srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id srv_f_forced_id srv_fqdn srv_port srvrecord srv_use_ssl srv_check_port srv_check_addr srv_agent_addr srv_agent_port\n";
    std::fs::write(&file, format!("{text}3 app 1 a 127.0.0.1 2 1 1 1 120 6 4 0 3 0 0 0 - {a} - 0 0 - - 0\n")).unwrap();
    let (port, _admin, _running) = proxy("with", Some(&file), a, b);
    let answers = who(port, "/app");
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(answers, BTreeSet::from(["b".to_string()]), "the route answers from b only: {answers:?}");
}

#[test]
fn a_route_without_a_state_file_keeps_all_its_servers() {
    let (a, b) = (says("a"), says("b"));
    let (port, _admin, _running) = proxy("without", None, a, b);
    assert_eq!(who(port, "/app"), BTreeSet::from(["a".to_string(), "b".to_string()]));
}
