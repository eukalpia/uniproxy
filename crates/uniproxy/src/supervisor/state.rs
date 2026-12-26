//! The master's side of the link to a worker, and of the server state (see `server_state`): it asks
//! the running worker, and writes what the worker answers into the file.

use std::collections::hash_map::DefaultHasher;
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::process::Child;
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_admin::state_file::MAX_FILE;
use uniproxy_config::Config;
use uniproxy_io::link::{Answers, Missed, Said};
use uniproxy_rt::note;

use crate::cli::Args;
use crate::server_state;

use super::Worker;
use writer::Writer;

mod writer;

/// How often the worker is asked. When it crashes, or the machine loses its power, the file is no
/// older than this: a server that has been back at work for months must not return to the
/// maintenance it was in at the last reload.
const EVERY: Duration = Duration::from_secs(5);

/// How long an answer is waited for. Meanwhile the master does nothing else.
const WAIT: Duration = Duration::from_secs(1);

/// How long the disk is waited for, when somebody is about to read the file or the process ends.
const DISK: Duration = Duration::from_secs(10);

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

    /// The state of the worker as it is now.
    fn ask(&mut self, worker: &mut Child) -> Result<Vec<u8>, Missed> {
        if self.owes {
            self.answer()?; // of an earlier time
        }
        super::signal(worker, libc::SIGUSR1);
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
    writer: Option<Writer>,
    /// A hash of what the file says, or will.
    written: Option<u64>,
    asked: Instant,
    /// The last worker did not answer, and the operator has been told.
    failing: bool,
}

impl Keeper {
    pub(super) fn of(config: &Config, args: &Args) -> Keeper {
        let path = config.server_state.as_ref().filter(|s| s.save).map(|s| server_state::path_of(s, args.source.dir()));
        Keeper { path, writer: None, written: None, asked: Instant::now(), failing: false }
    }

    /// Refuses the start when the file could not be written.
    pub(super) fn check(&self) -> Result<(), String> {
        self.path.as_deref().map_or(Ok(()), |path| server_state::check_dir("server_state.file", path))
    }

    /// Asks from time to time.
    pub(super) fn tick(&mut self, worker: &mut Worker) {
        if self.path.is_some() && self.asked.elapsed() >= EVERY {
            let answer = worker.link.ask(&mut worker.process);
            self.keep(answer);
        }
    }

    /// Asks, and writes the answer before the next worker reads it.
    pub(super) fn save(&mut self, worker: &mut Worker) {
        if self.path.is_some() {
            let answer = worker.link.ask(&mut worker.process);
            self.keep(answer);
            self.settle();
        }
    }

    /// Writes what a worker says that has been told to stop.
    pub(super) fn save_last(&mut self, link: &mut Link) {
        if self.path.is_some() {
            let answer = link.last_words();
            self.keep(answer);
            self.settle();
        }
    }

    fn keep(&mut self, answer: Result<Vec<u8>, Missed>) {
        self.asked = Instant::now();
        let Some(path) = &self.path else { return };
        let done = match answer {
            Err(e) => Err(format!("the worker did not say it: {e}")),
            Ok(text) if text.is_empty() => Ok(()),
            Ok(text) => {
                let says = substance(&text);
                if self.written == Some(says) && !self.writer.as_ref().is_some_and(Writer::has_failed) {
                    return;
                }
                let writer = self.writer.take().map_or_else(|| Writer::start(store_into(path.clone())), Ok);
                writer.map_err(|e| e.to_string()).map(|writer| {
                    writer.write(text);
                    (self.writer, self.written) = (Some(writer), Some(says));
                })
            }
        };
        if let Err(e) = &done
            && !self.failing
        {
            note!("warning: server state {}: not saved: {e}", path.display());
        }
        self.failing = done.is_err();
    }

    fn settle(&self) {
        if let (Some(path), Some(writer)) = (&self.path, &self.writer)
            && !writer.settle(DISK)
        {
            note!("warning: server state {}: the disk has not taken it for {DISK:?}; going on without", path.display());
        }
    }
}

/// Writes the file, and tells the operator once when that is not possible any more.
fn store_into(path: PathBuf) -> impl FnMut(&[u8]) -> bool + Send + 'static {
    let mut failing = false;
    move |text| {
        let done = server_state::store(&path, text);
        if let Err(e) = &done
            && !failing
        {
            note!("warning: server state {}: not saved: {e}", path.display());
        }
        failing = done.is_err();
        !failing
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
