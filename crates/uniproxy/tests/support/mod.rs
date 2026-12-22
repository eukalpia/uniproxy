//! Running the binary.
#![allow(dead_code)]

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub const BIN: &str = env!("CARGO_BIN_EXE_uniproxy");

pub fn write_config(name: &str, text: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.yaml", std::process::id()));
    std::fs::write(&p, text).unwrap();
    p
}

pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A running uniproxy. Stopped with SIGTERM first: the master forwards it to its worker. A
/// bare SIGKILL of the master would leave the worker draining on its own (up to
/// `hard_stop_after`) and holding the port for later tests. SIGKILL only after 5 s.
pub struct Proc(pub Child);

pub fn start(config: &Path) -> Proc {
    Proc(Command::new(BIN).arg("-c").arg(config).args(["--threads", "2"]).spawn().unwrap())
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
