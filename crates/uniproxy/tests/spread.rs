//! `limits.spread_checks` and `limits.max_spread_checks`: the moments at which the backends see
//! their health checks.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::support::{free_port, start, write_config};

/// A server that answers every request and records when each one came.
fn timed() -> (u16, Arc<Mutex<Vec<Instant>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<Instant>>> = Arc::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let log = log.clone();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    if !matches!(s.read(&mut byte), Ok(1)) {
                        return;
                    }
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        log.lock().unwrap().push(Instant::now());
                        head.clear();
                        if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (port, seen)
}

fn config(limits: &str, health: &str, servers: &[u16]) -> String {
    let (port, admin) = (free_port(), free_port());
    let to: Vec<String> = servers.iter().enumerate().map(|(i, p)| format!("{{addr: \"127.0.0.1:{p}\", name: s{i}}}")).collect();
    format!(
        "listen: {{http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}}\n{limits}sites:\n  \"*\":\n    tls: off\n    routes:\n      - name: app\n        path: \"/*\"\n        to: [{}]\n        {health}\n",
        to.join(", ")
    )
}

/// The intervals between the checks of one backend, after the first.
fn gaps(seen: &Mutex<Vec<Instant>>) -> Vec<Duration> {
    let v = seen.lock().unwrap();
    v.windows(2).map(|w| w[1].duration_since(w[0])).collect()
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    let by = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < by, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// With `spread-checks 50`, an interval of 100 ms is moved at random between 50 and 150 ms: the
/// gaps between the checks of one backend are not all the same.
#[test]
fn spread_checks_moves_the_intervals_at_random() {
    let (port, seen) = timed();
    let text = config("limits: {spread_checks: 50}\n", "health: {path: /check, every: 100ms, rise: 1, fall: 1, init_state: fully-up}", &[port]);
    let _running = start(&write_config("spread-random", &text));
    wait_for("twenty checks", || seen.lock().unwrap().len() >= 21);
    let g = gaps(&seen);
    let (min, max) = (g.iter().min().unwrap(), g.iter().max().unwrap());
    assert!(*min < Duration::from_millis(85), "no short interval in {g:?}");
    assert!(*max > Duration::from_millis(115), "no long interval in {g:?}");
}

/// With `max-spread-checks 1s`, the first checks of three servers with an interval of 30 s all start
/// within that second; without the limit they would start at 0, 10 and 20 seconds.
#[test]
fn max_spread_checks_brings_the_first_checks_together() {
    let servers: Vec<(u16, Arc<Mutex<Vec<Instant>>>)> = (0..3).map(|_| timed()).collect();
    let ports: Vec<u16> = servers.iter().map(|s| s.0).collect();
    let text = config("limits: {max_spread_checks: 1s}\n", "health: {path: /check, every: 30s, rise: 1, fall: 1, init_state: fully-up}", &ports);
    let started = Instant::now();
    let _running = start(&write_config("spread-first", &text));
    for (_, seen) in &servers {
        wait_for("the first check of every server", || !seen.lock().unwrap().is_empty());
    }
    assert!(started.elapsed() < Duration::from_secs(4), "the first checks took {:?}", started.elapsed());
}
