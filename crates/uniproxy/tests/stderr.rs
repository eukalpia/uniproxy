//! The proxy goes on, and stops when told to, when nobody reads what it writes to stderr: a
//! log daemon was restarted, a terminal was closed.

#[path = "support/mod.rs"]
mod support;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use support::{BIN, Proc, connect, free_port, write_config};

/// `args`: how the process runs, with a master or without.
fn serves_and_stops(name: &str, args: &[&str]) {
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = echo.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in echo.incoming() {
            let mut s = s.unwrap();
            let mut b = [0; 2];
            if s.read_exact(&mut b).is_ok() {
                s.write_all(&b).unwrap();
            }
        }
    });
    // The other server is not there: every request that is given to it is a line on stderr.
    let (port, dead) = (free_port(), free_port());
    let config = write_config(name, &format!("tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"127.0.0.1:{dead}\", \"{to}\"]\n    health: off\n"));
    let mut child = Command::new(BIN).arg("-c").arg(config).args(["--threads", "2"]).args(args).stderr(Stdio::piped()).spawn().unwrap();
    let stderr = child.stderr.take();
    let mut p = Proc(child);
    connect(port);
    drop(stderr);
    for _ in 0..8 {
        let mut s = connect(port);
        s.write_all(b"hi").unwrap();
        let mut b = [0; 2];
        s.read_exact(&mut b).expect("the other server answers");
        assert_eq!(&b, b"hi");
    }
    assert!(Command::new("kill").args(["-TERM", &p.0.id().to_string()]).status().unwrap().success());
    let told = Instant::now();
    let status = loop {
        if let Some(status) = p.0.try_wait().unwrap() {
            break status;
        }
        assert!(told.elapsed() < Duration::from_secs(10), "still there 10 s after SIGTERM");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status}");
}

#[test]
fn a_process_without_a_master_outlives_the_reader_of_its_stderr() {
    serves_and_stops("deaf-alone", &["--no-supervisor"]);
}

#[test]
fn a_master_and_its_worker_outlive_the_reader_of_their_stderr() {
    serves_and_stops("deaf-master", &[]);
}
