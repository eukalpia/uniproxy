//! `stick on src` on a TCP listener, through the program: two servers that say which one they
//! are. The client that comes again goes to the server of its entry, and the entry names the
//! server that answered first.

use crate::support;

use std::io::{Read, Write};
use std::net::TcpListener;

use support::{connect, free_port, start_on_one, write_config};

/// A server that first sends its tag, then echoes what it gets.
fn tagged(tag: u8) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                if s.write_all(&[tag]).is_err() {
                    return;
                }
                let mut got = [0u8; 64];
                while let Ok(n @ 1..) = s.read(&mut got) {
                    if s.write_all(&got[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// Connects, reads the tag, and sends a byte that must come back: the connection is through.
fn who(listen: u16) -> u8 {
    let mut c = connect(listen);
    let mut tag = [0u8; 1];
    c.read_exact(&mut tag).expect("the tag of the server");
    c.write_all(b"p").unwrap();
    let mut echo = [0u8; 1];
    c.read_exact(&mut echo).expect("the echo");
    tag[0]
}

fn config(listen: u16, a: u16, b: u16, stick: &str) -> String {
    let lines = if stick.is_empty() { String::new() } else { format!("    stick: [\"{stick}\"]\n") };
    format!(
        "stick_tables:\n\
         \x20 per_ip: {{type: ip, size: 1k, expire: 1m, store: [\"server_id\"]}}\n\
         tcp:\n\
         \x20 - listen: \"127.0.0.1:{listen}\"\n\
         \x20   to: [\"127.0.0.1:{a}\", \"127.0.0.1:{b}\"]\n\
         \x20   health: off\n\
         {lines}"
    )
}

#[test]
fn a_client_that_comes_again_goes_to_the_server_of_its_entry() {
    let (a, b, listen) = (tagged(b'A'), tagged(b'B'), free_port());
    let _running = start_on_one(&write_config("tcp-stick-match", &config(listen, a, b, "on src table per_ip")));
    let first = who(listen);
    assert_eq!(first, b'A', "round robin starts with the first server");
    assert_eq!(who(listen), first, "the second connection goes where the entry says");
    assert_eq!(who(listen), first, "and the third");
}

#[test]
fn without_a_stick_line_the_same_client_alternates() {
    let (a, b, listen) = (tagged(b'A'), tagged(b'B'), free_port());
    let _running = start_on_one(&write_config("tcp-stick-none", &config(listen, a, b, "")));
    assert_eq!(who(listen), b'A');
    assert_eq!(who(listen), b'B');
}

#[test]
fn the_check_of_a_configuration_accepts_a_stick_line_and_refuses_store_response() {
    let (a, b, listen) = (tagged(b'A'), tagged(b'B'), free_port());
    let path = write_config("tcp-stick-check", &config(listen, a, b, "on src table per_ip"));
    let out = std::process::Command::new(support::BIN).arg("-c").arg(&path).arg("--check").output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let bad = config(listen, a, b, "store-response src table per_ip");
    let path = write_config("tcp-stick-bad", &bad);
    let out = std::process::Command::new(support::BIN).arg("-c").arg(&path).arg("--check").output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("store-response"), "{}", String::from_utf8_lossy(&out.stderr));
}
