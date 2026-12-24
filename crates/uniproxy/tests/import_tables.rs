//! A HAProxy configuration with a stick table, imported and started: the connection limit per
//! source that it says is kept by the program.

use crate::support;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};

use support::{connect, free_port, start, write_config};

/// An echo server: every chunk it reads goes back at once.
fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            std::thread::spawn(move || {
                let mut got = [0u8; 1024];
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

/// Sends a byte and expects it back.
fn served(c: &mut std::net::TcpStream) -> bool {
    c.write_all(b"p").is_ok() && {
        let mut b = [0u8; 1];
        matches!(c.read(&mut b), Ok(1))
    }
}

#[test]
fn an_imported_limit_per_source_refuses_the_third_connection() {
    let (port, to) = (free_port(), echo());
    let haproxy = format!(
        "backend tcpt\n\
        \x20   mode tcp\n\
        \x20   stick-table type ip size 1k expire 1m store conn_cur\n\
        frontend pg\n\
        \x20   bind 127.0.0.1:{port}\n\
        \x20   mode tcp\n\
        \x20   acl busy src_conn_cur(tcpt) gt 2\n\
        \x20   tcp-request connection track-sc0 src table tcpt\n\
        \x20   tcp-request connection reject if busy\n\
        \x20   default_backend db\n\
        backend db\n\
        \x20   mode tcp\n\
        \x20   server d1 127.0.0.1:{to}\n"
    );
    let converted = uniproxy_import::convert(&haproxy, "haproxy.cfg", None);
    let yaml = converted.yaml.unwrap_or_else(|| panic!("does not convert: {:?}", converted.diagnostics));
    let _running = start(&write_config("import-tables", &yaml));
    let mut first = connect(port);
    let mut second = connect(port);
    assert!(served(&mut first) && served(&mut second), "two connections are served");
    let mut third = connect(port);
    let mut b = [0u8; 1];
    let refused = matches!(third.read(&mut b), Ok(0) | Err(_));
    assert!(refused, "the third connection from the same address is refused");
    first.shutdown(Shutdown::Both).unwrap();
    drop(first);
    // Once one has left, a new connection gets in again. Polls: the proxy learns of the close a
    // moment later.
    let mut attempts = 0;
    let mut got_in = None;
    while attempts < 300 && got_in.is_none() {
        attempts += 1;
        let mut c = connect(port);
        if served(&mut c) {
            got_in = Some(c);
        } else {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    assert!(got_in.is_some(), "no connection got in after one left ({attempts} attempts)");
}
