//! `stats_file`: the counters are written to the file at a graceful stop and read at the next
//! start, and `dump stats-file` shows them by guid. The real program runs.

use std::io::{Read, Write};
use std::path::PathBuf;

use crate::support::{Proc, api, connect, free_port, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// An HTTP server that says `name` and counts nothing.
fn says(name: &'static str) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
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

/// One request through the site, on a connection of its own.
fn get(port: u16) {
    let mut s = connect(port);
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut answer = String::new();
    let _ = s.read_to_string(&mut answer);
}

/// The file of this test, not there yet.
fn file_of(name: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.stats", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// The value of column `name` in the row of `guid` in the section that starts with `section`.
fn cell(dump: &str, section: &str, guid: &str, name: &str) -> Option<u64> {
    let mut lines = dump.lines().skip_while(|l| !l.starts_with(section));
    let header: Vec<&str> = lines.next()?.split(',').collect();
    let col = header.iter().position(|h| *h == name)?;
    let row = lines.find(|l| l.split(',').next() == Some(guid))?;
    row.split(',').nth(col)?.parse().ok()
}

/// A site whose route `app` has the guid `app-route`, and whose server `a` has `srv-a`.
fn config(name: &str, port: u16, admin: u16, file: &std::path::Path, to: u16) -> PathBuf {
    write_config(
        name,
        &format!(
            "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\n\
             api: {{token: {TOKEN}}}\n\
             stats_file: \"{}\"\n\
             sites:\n  \"*\":\n    tls: off\n    routes:\n      - name: app\n        guid: app-route\n        path: \"/*\"\n        to: [{{addr: \"127.0.0.1:{to}\", name: a, guid: srv-a}}]\n        health: off\n",
            file.display()
        ),
    )
}

#[test]
fn the_counters_are_written_at_a_stop_and_are_the_base_of_the_next_start() {
    let file = file_of("counters");
    let to = says("a");
    let (port, admin) = (free_port(), free_port());
    let cfg = config("counters-first", port, admin, &file, to);
    let first = Proc(std::process::Command::new(crate::support::BIN).arg("-c").arg(&cfg).args(["--threads", "2"]).spawn().unwrap());
    for _ in 0..5 {
        get(port);
    }
    let dump = api(admin, TOKEN, "dump stats-file");
    assert_eq!(cell(&dump, "#be", "app-route", "req_tot"), Some(5), "{dump}");
    assert_eq!(cell(&dump, "#be", "srv-a", "req_tot"), Some(5), "{dump}");
    drop(first);
    let written = std::fs::read_to_string(&file).expect("the file is written at the graceful stop");
    assert_eq!(cell(&written, "#be", "app-route", "req_tot"), Some(5), "{written}");

    // The next process starts with what the file has, before any request.
    let (port, admin) = (free_port(), free_port());
    let cfg = config("counters-second", port, admin, &file, to);
    let second = Proc(std::process::Command::new(crate::support::BIN).arg("-c").arg(&cfg).args(["--threads", "2"]).spawn().unwrap());
    let at_start = api(admin, TOKEN, "dump stats-file");
    assert_eq!(cell(&at_start, "#be", "app-route", "req_tot"), Some(5), "{at_start}");
    get(port);
    let after = api(admin, TOKEN, "dump stats-file");
    assert_eq!(cell(&after, "#be", "app-route", "req_tot"), Some(6), "{after}");
    assert_eq!(api(admin, TOKEN, "clear counters all"), "");
    let cleared = api(admin, TOKEN, "dump stats-file");
    assert_eq!(cell(&cleared, "#be", "app-route", "req_tot"), Some(0), "clearing drops what was preloaded: {cleared}");
    drop(second);
    let _ = std::fs::remove_file(&file);
}

#[test]
fn a_file_that_is_not_one_does_not_stop_the_start() {
    let file = file_of("garbage");
    std::fs::write(&file, "this is not a stats-file\n#be guid,stot,\napp-route,9,\n").unwrap();
    let to = says("a");
    let (port, admin) = (free_port(), free_port());
    let cfg = config("garbage", port, admin, &file, to);
    let proc = Proc(std::process::Command::new(crate::support::BIN).arg("-c").arg(&cfg).args(["--threads", "2"]).spawn().unwrap());
    get(port);
    let dump = api(admin, TOKEN, "dump stats-file");
    assert_eq!(cell(&dump, "#be", "app-route", "req_tot"), Some(1), "the broken file gave no counters: {dump}");
    drop(proc);
    let _ = std::fs::remove_file(&file);
}
