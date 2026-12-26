//! `cache.disk` of the whole program: over a reload, a worker that dies, and a restart.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use crate::support::{BIN, connect, free_port, get, start, try_api, write_config};

const LEN: usize = 60_000;

/// A server whose answers have a number and may be kept, and how many it has given.
fn counting() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let (Ok(mut s), counted) = (s, counted.clone()) else { continue };
            std::thread::spawn(move || {
                let (mut head, mut byte) = (Vec::new(), [0u8; 1]);
                while !head.ends_with(b"\r\n\r\n") {
                    if !matches!(s.read(&mut byte), Ok(1)) {
                        return;
                    }
                    head.push(byte[0]);
                }
                let n = counted.fetch_add(1, SeqCst) + 1;
                let body = format!("{n:<LEN$}");
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncache-control: max-age=600\r\nconnection: close\r\ncontent-length: {LEN}\r\n\r\n{body}").as_bytes());
            });
        }
    });
    (port, count)
}

/// Which answer the proxy gives for `/large`.
fn answer(port: u16) -> String {
    let mut s = connect(port);
    s.write_all(b"GET /large HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    let (head, body) = said.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK") && body.len() == LEN, "{head}");
    body.trim_end().to_owned()
}

fn wait_for(what: &str, is: impl Fn() -> bool) {
    let began = Instant::now();
    while !is() {
        assert!(began.elapsed() < Duration::from_secs(15), "in vain: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Top(PathBuf);

impl Top {
    fn new(name: &str) -> Top {
        let top = std::fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        std::fs::create_dir_all(&top).unwrap();
        Top(top)
    }
}

impl Drop for Top {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn what_is_stored_outlives_a_reload_a_crash_and_a_restart() {
    let top = Top::new("cache-disk");
    let (server, asked) = counting();
    let (http, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{http}\", https: off, admin: \"127.0.0.1:{admin}\"}}\nlog: {{access: off}}\nsites:\n  a.test:\n    to: 127.0.0.1:{server}\n    health: off\n    \
         cache: {{size: 1m, max_age: 1h, disk: {{path: {}, size: 50m, min_free: 1b}}}}\n",
        top.0.join("cache").display()
    );
    let config = write_config("cache-disk", &text);
    let pid = || try_api(admin, "", "show info").and_then(|info| info.lines().find_map(|l| l.strip_prefix("Pid: ")?.parse::<u32>().ok()));
    let files = |n: usize| get(admin, "/metrics").contains(&format!("uniproxy_cache_disk_files{{site=\"a.test\"}} {n}\n"));

    let master = start(&config);
    assert_eq!(answer(http), "1");
    wait_for("it is stored", || files(1));
    assert_eq!(answer(http), "1");

    let first = pid().unwrap();
    assert!(Command::new("kill").args(["-HUP", &master.0.id().to_string()]).status().unwrap().success());
    wait_for("another worker", || pid().is_some_and(|now| now != first));
    wait_for("it has read the directory", || files(1));
    assert_eq!(answer(http), "1", "after a reload");

    let second = pid().unwrap();
    assert!(Command::new("kill").args(["-KILL", &second.to_string()]).status().unwrap().success());
    wait_for("another worker", || pid().is_some_and(|now| now != second));
    wait_for("it has read the directory", || files(1));
    assert_eq!(answer(http), "1", "after a crash");

    drop(master);
    let _again = start(&config);
    wait_for("it has read the directory", || files(1));
    assert_eq!(answer(http), "1", "after a restart");
    assert_eq!(asked.load(SeqCst), 1);
}

#[test]
fn a_directory_that_is_no_good_stops_the_start() {
    let top = Top::new("cache-disk-refused");
    std::fs::create_dir(top.0.join("real")).unwrap();
    std::os::unix::fs::symlink("real", top.0.join("link")).unwrap();
    let text = format!(
        "listen: {{http: \"127.0.0.1:{}\", https: off}}\nsites:\n  a.test:\n    to: 127.0.0.1:1\n    cache: {{size: 1m, disk: {{path: {}, size: 50m}}}}\n",
        free_port(),
        top.0.join("link").display()
    );
    let out = Command::new(BIN).arg("-c").arg(write_config("cache-disk-refused", &text)).args(["--threads", "1"]).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && said.contains("site a.test: cache.disk ") && said.contains("it is a symbolic link"), "{said}");
}
