//! A master whose words are heard: which worker serves, and what has become of a reload.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{BIN, Proc};

/// How long something may take that needs a new process.
pub const PATIENCE: Duration = Duration::from_secs(15);

pub struct Master {
    pub process: Proc,
    said: Arc<Mutex<Vec<String>>>,
}

pub fn kill(signal: &str, pid: u32) {
    assert!(Command::new("kill").args([signal, &pid.to_string()]).status().unwrap().success(), "{signal} {pid}");
}

/// Whether there is such a process. (One that has ended and that nobody has asked about counts as well.)
pub fn is_there(pid: u32) -> bool {
    Command::new("kill").args(["-0", &pid.to_string()]).stderr(Stdio::null()).status().unwrap().success()
}

pub fn wait_for(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let since = Instant::now();
    while !done() {
        assert!(since.elapsed() < within, "after {:?}: {what}", since.elapsed());
        std::thread::sleep(Duration::from_millis(10));
    }
}

impl Master {
    /// Starts it and waits for its first worker.
    pub fn start(config: &Path) -> Master {
        let m = Master::run(Command::new(BIN).arg("-c").arg(config).args(["--threads", "2"]));
        m.hears("running worker ");
        m
    }

    pub fn run(command: &mut Command) -> Master {
        let mut child = command.stderr(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
        let from = BufReader::new(child.stderr.take().unwrap());
        let said = Arc::new(Mutex::new(Vec::new()));
        let to = said.clone();
        std::thread::spawn(move || from.lines().map_while(Result::ok).for_each(|line| to.lock().unwrap().push(line)));
        Master { process: Proc(child), said }
    }

    pub fn pid(&self) -> u32 {
        self.process.0.id()
    }

    pub fn said(&self) -> Vec<String> {
        self.said.lock().unwrap().clone()
    }

    /// How often it has said `what`.
    pub fn times(&self, what: &str) -> usize {
        self.said.lock().unwrap().iter().filter(|line| line.contains(what)).count()
    }

    /// Waits until it has said `what`, once.
    pub fn hears(&self, what: &str) {
        self.hears_again(what, 0);
    }

    /// Waits until it has said `what` more than `before` times.
    pub fn hears_again(&self, what: &str, before: usize) {
        let since = Instant::now();
        while self.times(what) <= before {
            assert!(since.elapsed() < PATIENCE, "\"{what}\" is not said:\n{}", self.said().join("\n"));
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The worker that serves, by what was said last of one.
    pub fn worker(&self) -> u32 {
        let of = |line: &String| {
            let rest = [("running worker ", ""), ("worker ", " started"), ("reloaded: worker ", " replaces")]
                .iter()
                .find_map(|(before, after)| line.split_once(before).map(|(_, rest)| rest).filter(|rest| rest.contains(after)))?;
            rest.split(' ').next()?.parse().ok()
        };
        self.said.lock().unwrap().iter().rev().find_map(of).expect("a worker")
    }

    /// Has it read `config` anew, and waits until the new worker serves.
    pub fn reload(&self) {
        let before = self.times("reloaded: worker ");
        kill("-HUP", self.pid());
        self.hears_again("reloaded: worker ", before);
    }

    /// Kills the worker, and waits for the next one.
    pub fn crash(&self) {
        let before = self.times(" started");
        kill("-KILL", self.worker());
        self.hears_again(" started", before);
    }

    /// Stops it and waits for its end.
    pub fn stop(&mut self) -> ExitStatus {
        kill("-TERM", self.pid());
        self.process.0.wait().unwrap()
    }
}

/// A server that sends back what it gets.
pub fn echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0; 4096];
                while let Ok(n @ 1..) = s.read(&mut buf) {
                    if s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// Whether `word` comes back on this connection.
pub fn echoes(s: &mut TcpStream, word: &[u8]) -> bool {
    let mut got = vec![0; word.len()];
    s.write_all(word).is_ok() && s.read_exact(&mut got).is_ok() && got == word
}
