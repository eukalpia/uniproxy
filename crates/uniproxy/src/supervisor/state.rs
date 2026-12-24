//! The master's side of the link to a worker, and of the server state (see `server_state`): it asks
//! the running worker, and writes what the worker answers into the file.

use std::collections::hash_map::DefaultHasher;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_admin::state_file::MAX_FILE;
use uniproxy_config::Config;
use uniproxy_io::inherit;
use uniproxy_io::link::{Answers, Missed, Said};
use uniproxy_rt::note;

use crate::cli::Args;
use crate::server_state;

/// How often the worker is asked. When it crashes, or the machine loses its power, the file is no
/// older than this: a server that has been back at work for months must not return to the
/// maintenance it was in at the last reload.
const EVERY: Duration = Duration::from_secs(5);

/// How long an answer is waited for. Meanwhile the master does nothing else.
const WAIT: Duration = Duration::from_secs(1);

/// The link to a worker.
pub(super) struct Link {
    answers: Answers,
    /// It has been asked, and has not answered yet. It is not asked again before that: signals that
    /// wait are one signal, and there would be fewer answers than questions.
    owes: bool,
    closed: Vec<Addr>,
}

impl Link {
    pub(super) fn new(from: File) -> Link {
        Link { answers: Answers::new(from), owes: false, closed: Vec::new() }
    }

    /// The state of the worker `pid` as it is now.
    fn ask(&mut self, pid: u32) -> Result<Vec<u8>, Missed> {
        if self.owes {
            self.answer()?; // of an earlier time
        }
        let _ = inherit::kill(pid, libc::SIGUSR1);
        self.owes = true;
        self.answer()
    }

    fn answer(&mut self) -> Result<Vec<u8>, Missed> {
        loop {
            match self.answers.next(MAX_FILE, WAIT)? {
                Said::Closed(addr) => self.closed.push(addr),
                Said::State(text) => {
                    self.owes = false;
                    return Ok(text);
                }
            }
        }
    }

    /// The listeners that the worker has closed since the last call. Does not wait.
    pub(super) fn closed(&mut self) -> Vec<Addr> {
        loop {
            match self.answers.next(MAX_FILE, Duration::ZERO) {
                Ok(Said::Closed(addr)) => self.closed.push(addr),
                // Nobody waits for it any more, and there will be a newer one.
                Ok(Said::State(_)) => self.owes = false,
                Err(_) => return std::mem::take(&mut self.closed),
            }
        }
    }

    /// The state that a worker gives by itself when it is told to stop.
    fn last_words(&mut self) -> Result<Vec<u8>, Missed> {
        let earlier = if self.owes { Some(self.answer()?) } else { None };
        self.answer().or_else(|e| earlier.ok_or(e))
    }
}

/// The file, if the configuration has the process write one.
pub(super) struct Keeper {
    path: Option<PathBuf>,
    /// A hash of what the file says.
    written: Option<u64>,
    asked: Instant,
    /// The last attempt failed, and the operator has been told.
    failing: bool,
}

impl Keeper {
    pub(super) fn of(config: &Config, args: &Args) -> Keeper {
        let path = config.server_state.as_ref().filter(|s| s.save).map(|s| server_state::path_of(s, args.source.dir()));
        Keeper { path, written: None, asked: Instant::now(), failing: false }
    }

    /// Refuses the start when the file could not be written.
    pub(super) fn check(&self) -> Result<(), String> {
        self.path.as_deref().map_or(Ok(()), server_state::check_dir)
    }

    /// Asks from time to time.
    pub(super) fn tick(&mut self, pid: u32, link: &mut Link) {
        if self.path.is_some() && self.asked.elapsed() >= EVERY {
            self.save(pid, link);
        }
    }

    /// Asks, and writes the answer.
    pub(super) fn save(&mut self, pid: u32, link: &mut Link) {
        if self.path.is_some() {
            let answer = link.ask(pid);
            self.keep(answer);
        }
    }

    /// Writes what a worker says that has been told to stop.
    pub(super) fn save_last(&mut self, link: &mut Link) {
        if self.path.is_some() {
            let answer = link.last_words();
            self.keep(answer);
        }
    }

    fn keep(&mut self, answer: Result<Vec<u8>, Missed>) {
        self.asked = Instant::now();
        let Some(path) = &self.path else { return };
        let done = answer.map_err(|e| format!("the worker did not say it: {e}")).and_then(|text| {
            let says = substance(&text);
            if text.is_empty() || self.written == Some(says) {
                return Ok(());
            }
            server_state::store(path, &text).map(|()| self.written = Some(says)).map_err(|e| e.to_string())
        });
        if let Err(e) = &done
            && !self.failing
        {
            note!("warning: server state {}: not saved: {e}", path.display());
        }
        self.failing = done.is_err();
    }
}

/// A hash of `text` without the times since the last changes: they alone are no reason to write.
fn substance(text: &[u8]) -> u64 {
    const SINCE: usize = 9;
    let mut hash = DefaultHasher::new();
    for line in text.split(|&b| b == b'\n') {
        for (_, field) in line.split(|&b| b == b' ').enumerate().filter(|&(i, _)| i != SINCE || line.starts_with(b"#")) {
            field.hash(&mut hash);
        }
        b'\n'.hash(&mut hash);
    }
    hash.finish()
}

#[cfg(test)]
mod tests {
    use super::substance;

    #[test]
    fn only_a_change_other_than_of_the_time_is_one() {
        let line = |weight: u32, since: u32| format!("1\n# be_id\n3 app 1 s1 10.0.0.1 2 0 {weight} 1 {since} 6 3 4 6 0 0 0 - 80 - 0 0 - - 0\n").into_bytes();
        assert_eq!(substance(&line(5, 10)), substance(&line(5, 99)));
        assert_ne!(substance(&line(5, 10)), substance(&line(6, 10)));
        let moved = |host: &str| format!("1\n# moved app s1 {host}\n").into_bytes();
        assert_ne!(substance(&moved("10.0.0.1:80")), substance(&moved("10.0.0.2:80")));
    }
}
