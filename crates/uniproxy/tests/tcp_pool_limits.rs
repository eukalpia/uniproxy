//! `allbackups`, `fullconn` (and its automatic value) and `minconn` of a TCP listener, through the
//! program: real clients, and servers that say which one they are.

use crate::support;

use std::io::Read;
use std::net::TcpListener;
use std::time::Duration;

use support::{connect, free_port, start_on_one, write_config};

/// A server that sends its tag at once, then echoes.
fn tagged(tag: u8) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                use std::io::Write;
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

/// The tag of the server that answers, read within `wait`; `None` when nothing comes in time.
fn tag_within(listen: u16, wait: Duration) -> Option<u8> {
    let mut c = connect(listen);
    c.set_read_timeout(Some(wait)).unwrap();
    let mut tag = [0u8; 1];
    match c.read_exact(&mut tag) {
        Ok(()) => Some(tag[0]),
        Err(_) => None,
    }
}

/// A listener with two backup servers, the first of them holding one client at a time.
fn backups_config(listen: u16, a: u16, b: u16, allbackups: bool) -> String {
    format!(
        "tcp:\n\
         \x20 - listen: \"127.0.0.1:{listen}\"\n\
         \x20   health: off\n\
         \x20   allbackups: {allbackups}\n\
         \x20   timeouts: {{queue: 300ms}}\n\
         \x20   to:\n\
         \x20     - {{addr: \"127.0.0.1:{a}\", name: b1, backup: true, max_connections: 1}}\n\
         \x20     - {{addr: \"127.0.0.1:{b}\", name: b2, backup: true}}\n"
    )
}

#[test]
fn allbackups_lets_the_second_backup_take_the_client_when_the_first_is_full() {
    let (a, b, listen) = (tagged(b'A'), tagged(b'B'), free_port());
    let _running = start_on_one(&write_config("tcp-allbackups", &backups_config(listen, a, b, true)));
    let mut held = connect(listen);
    let mut tag = [0u8; 1];
    held.read_exact(&mut tag).unwrap();
    assert_eq!(tag[0], b'A', "the first backup takes the first client");
    assert_eq!(tag_within(listen, Duration::from_secs(3)), Some(b'B'), "allbackups: the second backup takes the next");
    drop(held);
}

#[test]
fn without_allbackups_a_full_first_backup_is_not_replaced_by_the_second() {
    let (a, b, listen) = (tagged(b'A'), tagged(b'B'), free_port());
    let _running = start_on_one(&write_config("tcp-no-allbackups", &backups_config(listen, a, b, false)));
    let mut held = connect(listen);
    let mut tag = [0u8; 1];
    held.read_exact(&mut tag).unwrap();
    assert_eq!(tag[0], b'A');
    assert_eq!(tag_within(listen, Duration::from_millis(1500)), None, "only the first backup takes clients");
    drop(held);
}

/// A listener of `max_connections` 10 whose one server ramps from `minconn` 1 to 10 with the load.
fn ramp_config(listen: u16, a: u16, fullconn: Option<u32>) -> String {
    let fullconn = fullconn.map(|n| format!("    fullconn: {n}\n")).unwrap_or_default();
    format!(
        "tcp:\n\
         \x20 - listen: \"127.0.0.1:{listen}\"\n\
         \x20   max_connections: 10\n\
         \x20   health: off\n\
         {fullconn}\
         \x20   to:\n\
         \x20     - {{addr: \"127.0.0.1:{a}\", name: a, max_connections: 10, minconn: 1}}\n"
    )
}

/// The automatic `fullconn` is 10 % of the listener's maxconn, here 1: one client on the server
/// already puts the load at `fullconn`, so the limit is `max_connections` and the second client
/// gets in at once.
#[test]
fn the_automatic_fullconn_is_a_tenth_of_the_listeners_maxconn() {
    let (a, listen) = (tagged(b'A'), free_port());
    let _running = start_on_one(&write_config("tcp-ramp-auto", &ramp_config(listen, a, None)));
    let mut held = connect(listen);
    let mut tag = [0u8; 1];
    held.read_exact(&mut tag).unwrap();
    assert_eq!(tag_within(listen, Duration::from_secs(3)), Some(b'A'), "the limit is the maxconn, not the minconn");
    drop(held);
}

/// With `fullconn` set to 100 the limit stays at `minconn` while the load is low: the second client
/// waits for the first to leave.
#[test]
fn an_explicit_fullconn_keeps_the_limit_at_minconn_under_low_load() {
    let (a, listen) = (tagged(b'A'), free_port());
    let _running = start_on_one(&write_config("tcp-ramp-explicit", &ramp_config(listen, a, Some(100))));
    let mut held = connect(listen);
    let mut tag = [0u8; 1];
    held.read_exact(&mut tag).unwrap();
    assert_eq!(tag_within(listen, Duration::from_millis(800)), None, "the second client waits");
    drop(held);
}
