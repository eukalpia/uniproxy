//! Shutdown under a master: the signal that a terminal sends to the whole group, and a second
//! signal to the master. Each process runs in a group of its own, so the test itself is safe.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use crate::support::{BIN, connect, free_port, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// A server that takes `delay` to answer `slow`; `arrived` is set when a request has come.
fn slow(delay: Duration, arrived: Arc<AtomicBool>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let arrived = arrived.clone();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if !matches!(s.read(&mut byte), Ok(1)) {
                        return;
                    }
                    head.push(byte[0]);
                }
                arrived.store(true, SeqCst);
                std::thread::sleep(delay);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow");
            });
        }
    });
    port
}

/// A uniproxy in a group of its own, with one site whose only server is `server`.
fn start_in_group(name: &str, server: u16) -> (Child, u16, u16) {
    let (port, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nsites:\n  \"*\":\n    tls: off\n    routes:\n      - name: app\n        path: \"/*\"\n        to: [{{addr: \"127.0.0.1:{server}\", name: a}}]\n        health: off\n"
    );
    let config = write_config(name, &text);
    let child = Command::new(BIN).arg("-c").arg(&config).args(["--threads", "2"]).process_group(0).spawn().unwrap();
    (child, port, admin)
}

/// `target` is a process, or a group with a minus in front: without `--`, the `kill` of Linux takes
/// that for another signal.
fn signal(target: &str, sig: &str) {
    assert!(Command::new("kill").args([sig, "--", target]).status().unwrap().success());
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let by = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < by, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A terminal sends SIGINT to the whole group: the worker gets it, and so does the master. The
/// request in flight is answered whole; the repeated signal to the worker is not a reason to cut it.
#[test]
fn a_group_signal_lets_a_request_in_flight_finish() {
    let arrived = Arc::new(AtomicBool::new(false));
    let backend = slow(Duration::from_millis(1500), arrived.clone());
    let (mut child, port, _admin) = start_in_group("group-signal", backend);
    let client = std::thread::spawn(move || {
        let mut s = connect(port);
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
        let mut said = String::new();
        s.read_to_string(&mut said).unwrap();
        said
    });
    wait_for("the request reaches the server", || arrived.load(SeqCst));
    signal(&format!("-{}", child.id()), "-INT");
    let said = client.join().unwrap();
    assert!(said.starts_with("HTTP/1.1 200 OK") && said.ends_with("slow"), "cut in flight: {said:?}");
    wait_for("the process ends", || matches!(child.try_wait(), Ok(Some(_))));
}

/// A second signal to the master ends everything at once, though a request is still in flight.
#[test]
fn a_second_signal_to_the_master_ends_everything_at_once() {
    let arrived = Arc::new(AtomicBool::new(false));
    let backend = slow(Duration::from_secs(60), arrived.clone());
    let (mut child, port, _admin) = start_in_group("second-signal", backend);
    let _client = std::thread::spawn(move || {
        let mut s = connect(port);
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").ok();
        let mut sink = String::new();
        let _ = s.read_to_string(&mut sink);
    });
    wait_for("the request reaches the server", || arrived.load(SeqCst));
    let master = child.id().to_string();
    signal(&master, "-INT");
    std::thread::sleep(Duration::from_millis(300));
    assert!(matches!(child.try_wait(), Ok(None)), "the first signal waits for the request");
    signal(&master, "-INT");
    let started = Instant::now();
    wait_for("the master ends", || matches!(child.try_wait(), Ok(Some(_))));
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
}

/// `run.mworker_max_reloads 1`: a worker that is still serving a request after two reloads is killed
/// on the second one, and the request in flight ends with it.
#[test]
fn a_worker_that_outlives_the_reload_limit_is_killed() {
    let arrived = Arc::new(AtomicBool::new(false));
    let backend = slow(Duration::from_secs(60), arrived.clone());
    let (port, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nrun: {{mworker_max_reloads: 1}}\nsites:\n  \"*\":\n    tls: off\n    routes:\n      - name: app\n        path: \"/*\"\n        to: [{{addr: \"127.0.0.1:{backend}\", name: a}}]\n        health: off\n"
    );
    let config = write_config("max-reloads", &text);
    let mut child = Command::new(BIN).arg("-c").arg(&config).args(["--threads", "2"]).spawn().unwrap();
    let master = child.id();
    let client = std::thread::spawn(move || {
        let mut s = connect(port);
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
        let mut said = String::new();
        let _ = s.read_to_string(&mut said);
        said
    });
    wait_for("the request reaches the server", || arrived.load(SeqCst));
    let old = workers(master);
    // The first reload makes the first worker old, the second one counts a reload, the third is past 1.
    for _ in 0..3 {
        signal(&master.to_string(), "-HUP");
        let before = workers(master);
        wait_for("a new worker", || workers(master).iter().any(|w| !before.contains(w)));
    }
    let killed_at = Instant::now();
    wait_for("the first worker is gone", || !workers(master).iter().any(|w| old.contains(w)));
    assert!(killed_at.elapsed() < Duration::from_secs(5), "{:?}", killed_at.elapsed());
    let said = client.join().unwrap();
    assert!(!said.contains("slow"), "the request was answered by a worker that should be dead: {said:?}");
    signal(&master.to_string(), "-TERM");
    let _ = child.wait();
}

/// A package puts the new program in the place of the running one, and then asks for a reload: the system
/// knows the running one only as a file that is gone.
#[test]
fn a_reload_after_an_upgrade_in_place_starts_what_is_there_now() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("upgrade-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let program = dir.join("uniproxy");
    std::fs::hard_link(BIN, &program).unwrap();
    let port = free_port();
    let config = write_config("upgrade", &format!("listen: {{http: \"127.0.0.1:{port}\", https: off}}\nsites:\n  \"*\":\n    http_request: [\"return status 200\"]\n    to: a:1\n"));
    let mut child = Command::new(&program).arg("-c").arg(&config).args(["--threads", "1"]).spawn().unwrap();
    drop(connect(port));
    let old = workers(child.id());
    std::fs::remove_file(&program).unwrap();
    std::fs::hard_link(BIN, &program).unwrap();
    signal(&child.id().to_string(), "-HUP");
    wait_for("another worker", || workers(child.id()).iter().any(|w| !old.contains(w)));
    signal(&child.id().to_string(), "-TERM");
    assert!(child.wait().unwrap().success());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The processes that are children of `master`.
fn workers(master: u32) -> Vec<u32> {
    let out = Command::new("pgrep").args(["-P", &master.to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.trim().parse().ok()).collect()
}
