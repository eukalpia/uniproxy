//! `shutdown frontend`: the frontend is gone for good, its port is free, and the runtime API no
//! longer knows it.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};

use uniproxy_quic::Settings;
use uniproxy_rt as rt;

use crate::h3c::Client;
use crate::support::{api, connect, free_port, start, tls, write_config, try_api};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Waits until nobody has `port`: a process that only does not accept is not enough, for the kernel
/// goes on without it.
fn until_free(port: u16) {
    let started = Instant::now();
    while let Err(e) = TcpListener::bind(("127.0.0.1", port)) {
        assert!(started.elapsed() < Duration::from_secs(10), "port {port}: {e}");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}

#[test]
fn shutdown_frees_the_port_and_the_frontend_is_gone_for_good() {
    let (port, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nsites:\n  \"*\":\n    tls: off\n    to: [\"127.0.0.1:9\"]\n"
    );
    let _running = start(&write_config("shutdown-frontend", &text));
    let _ = connect(port);

    assert_eq!(api(admin, TOKEN, "shutdown frontend http"), "");
    until_free(port);

    assert_eq!(api(admin, TOKEN, "enable frontend http"), "No such frontend.\n");
    assert_eq!(api(admin, TOKEN, "disable frontend http"), "No such frontend.\n");
    assert_eq!(api(admin, TOKEN, "shutdown frontend http"), "No such frontend.\n");
    assert!(!api(admin, TOKEN, "show stat").contains("\nhttp,FRONTEND"), "a terminated frontend is not in the statistics");
}

#[test]
fn shutdown_frontend_needs_admin_and_names_a_frontend() {
    let (port, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nsites:\n  \"*\":\n    tls: off\n    to: [\"127.0.0.1:9\"]\n"
    );
    let _running = start(&write_config("shutdown-frontend-refused", &text));
    let refused = api(admin, "", "shutdown frontend http");
    assert!(refused.contains("Permission denied"), "{refused}");
    assert_eq!(api(admin, TOKEN, "shutdown frontend nope"), "No such frontend.\n");
    let _ = connect(port);
}

#[test]
fn shutdown_frees_a_tcp_frontend_too() {
    let (port, admin, tcp_port) = (free_port(), free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nsites:\n  \"*\":\n    tls: off\n    to: [\"127.0.0.1:9\"]\n\
         tcp:\n  - listen: \"127.0.0.1:{tcp_port}\"\n    to: [\"127.0.0.1:9\"]\n    health: off\n"
    );
    let _running = start(&write_config("shutdown-tcp-frontend", &text));
    let _ = connect(tcp_port);
    assert_eq!(api(admin, TOKEN, &format!("shutdown frontend tcp:127.0.0.1:{tcp_port}")), "");
    until_free(tcp_port);
    assert!(TcpStream::connect(("127.0.0.1", port)).is_ok(), "the HTTP frontend stays");
}

/// It is in the configuration still.
#[test]
fn the_next_worker_opens_what_was_shut() {
    let (admin, tcp_port) = (free_port(), free_port());
    let text = format!(
        "listen: {{admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\ntcp:\n  - listen: \"127.0.0.1:{tcp_port}\"\n    to: [\"127.0.0.1:9\"]\n    health: off\n"
    );
    let running = start(&write_config("shutdown-next", &text));
    let master = running.0.id().to_string();
    drop(connect(tcp_port));
    for next in [["kill", "-HUP", &master].as_slice(), &["pkill", "-KILL", "-P", &master]] {
        let started = Instant::now();
        // The worker that a reload has replaced may still answer (there it is shut already), or end before
        // it does.
        while try_api(admin, TOKEN, &format!("shutdown frontend tcp:127.0.0.1:{tcp_port}")).is_none_or(|said| !said.is_empty()) {
            assert!(started.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(20));
        }
        until_free(tcp_port);
        assert!(Command::new(next[0]).args(&next[1..]).status().unwrap().success());
        drop(connect(tcp_port));
    }
}

#[test]
fn shutdown_of_https_lets_no_more_clients_of_http3_in() {
    let (port, admin) = (free_port(), free_port());
    let pem = write_config("shutdown-http3-pem", &tls::leaf(&["a.test"]).both());
    let text = format!(
        "listen: {{http: off, https: \"127.0.0.1:{port}\", http3: on, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nsites:\n  a.test:\n    tls: {{cert: {pem:?}, key: {pem:?}}}\n    routes:\n      - redirect: {{to: \"https://b.test/\", code: 302}}\n"
    );
    let _running = start(&write_config("shutdown-http3", &text));
    drop(connect(port));
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    rt::block_on(async {
        let client = Client::connect(addr, "a.test").await;
        assert_eq!(client.read(client.send("GET", "a.test", "/", &[], None)).await.status, 302);
        assert_eq!(api(admin, TOKEN, "shutdown frontend https"), "");
        until_free(port);
        let asked = client.read(client.send("GET", "a.test", "/", &[], None)).await;
        assert_eq!(asked.status, 302, "who is connected stays so");
        let settings = Settings { handshake_timeout: Duration::from_secs(2), ..Settings::default() };
        assert!(Client::connect_with(addr, "a.test", settings).await.is_err());
    });
}
