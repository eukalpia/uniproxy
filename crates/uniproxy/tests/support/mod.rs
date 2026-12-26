//! Running the binary.
#![allow(dead_code)]

pub mod master;
pub mod tls;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub const BIN: &str = env!("CARGO_BIN_EXE_uniproxy");

pub fn write_config(name: &str, text: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.yaml", std::process::id()));
    std::fs::write(&p, text).unwrap();
    p
}

/// A port for a program that the test starts later. The system gives none of these to a
/// connection in the meantime, and a test that runs at the same time in another process looks for
/// its own among others.
pub fn free_port() -> u16 {
    const EACH: u32 = 20;
    static TAKEN: AtomicU32 = AtomicU32::new(0);
    loop {
        let n = std::process::id().wrapping_mul(EACH).wrapping_add(TAKEN.fetch_add(1, Ordering::Relaxed));
        let port = 10_000 + (n % 22_000) as u16;
        let Ok(looking) = TcpListener::bind(("127.0.0.1", port)) else { continue };
        drop(looking);
        // A program that another test is just starting has a copy of it until it runs, and as long as it has, nobody
        // can listen there.
        let is_free = || TcpStream::connect(("127.0.0.1", port)).is_err();
        let is_free_soon = || {
            std::thread::sleep(Duration::from_millis(2));
            is_free()
        };
        if is_free() || (0..1000).any(|_| is_free_soon()) {
            return port;
        }
    }
}

/// Connects to a port that may not be open yet.
pub fn connect(port: u16) -> TcpStream {
    let started = Instant::now();
    let s = loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => break s,
            Err(e) => assert!(started.elapsed() < Duration::from_secs(15), "port {port}: {e}"),
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

/// The whole answer of the admin endpoint to `request`, sent with these header lines and body. The
/// endpoint answers to localhost by name (see `listen.admin.names` for others).
fn ask(port: u16, request: &str, fields: &str, body: &str) -> String {
    try_ask(port, request, fields, body).expect("a head")
}

/// The same; `None`: the connection has ended without one, as it may when the process that took it ends.
fn try_ask(port: u16, request: &str, fields: &str, body: &str) -> Option<String> {
    let mut s = connect(port);
    s.write_all(format!("{request} HTTP/1.1\r\nHost: localhost\r\n{fields}\r\n{body}").as_bytes()).unwrap();
    let mut said = String::new();
    let read = s.read_to_string(&mut said);
    assert!(read.is_ok() || said.is_empty(), "{read:?} after {said}");
    Some(said.split_once("\r\n\r\n")?.1.to_owned())
}

pub fn get(port: u16, path: &str) -> String {
    ask(port, &format!("GET {path}"), "", "")
}

/// Runs a command of the runtime API; `token` lets it change things.
pub fn api(port: u16, token: &str, command: &str) -> String {
    try_api(port, token, command).expect("a head")
}

/// The same while one worker takes the place of another.
pub fn try_api(port: u16, token: &str, command: &str) -> Option<String> {
    let fields = format!("Authorization: Bearer {token}\r\nContent-Length: {}\r\n", command.len());
    try_ask(port, "POST /api", &fields, command)
}

/// A running uniproxy. Stopped with SIGTERM first: the master forwards it to its worker. A
/// bare SIGKILL of the master would leave the worker draining on its own (up to
/// `hard_stop_after`) and holding the port for later tests. SIGKILL only after 5 s.
pub struct Proc(pub Child);

pub fn start(config: &Path) -> Proc {
    start_on(2, config)
}

/// With one thread the servers take their turns in the order of the configuration. Each thread begins its
/// round at another server, and which thread a client gets is not known.
pub fn start_on_one(config: &Path) -> Proc {
    start_on(1, config)
}

fn start_on(threads: u32, config: &Path) -> Proc {
    Proc(Command::new(BIN).arg("-c").arg(config).args(["--threads", &threads.to_string()]).spawn().unwrap())
}

impl Drop for Proc {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = Command::new("kill").args(["-TERM", &self.0.id().to_string()]).status();
            let t = Instant::now();
            while matches!(self.0.try_wait(), Ok(None)) && t.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
