//! What the process tells its operator on stderr: a server that went down, a certificate that
//! came, a reload that failed.
//!
//! Such a line must not be able to stop the proxy. `eprintln!` is: it panics when nobody reads
//! stderr any more (a log daemon that was restarted), and it waits when the reader is slow, on
//! an event loop together with all of its connections. So the lines go through a queue to a
//! thread of their own. What does not fit is lost, and the next line says how many were.

use std::fmt;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

/// Lines that may wait for the writer.
const QUEUE: usize = 1024;

/// How long [`flush`] waits for a reader that does not read.
const PATIENCE: Duration = Duration::from_secs(1);

enum Item {
    Line(String),
    /// Everything before this has been written.
    Mark(SyncSender<()>),
}

static WRITER: OnceLock<SyncSender<Item>> = OnceLock::new();
static LOST: AtomicU64 = AtomicU64::new(0);

/// The most startup lines kept for `show startup-logs`.
const STARTUP_LIMIT: usize = 64 * 1024;

/// The lines told before [`mark_serving`], up to [`STARTUP_LIMIT`] bytes.
static STARTUP: Mutex<String> = Mutex::new(String::new());
static SERVING: AtomicBool = AtomicBool::new(false);
/// Startup lines are kept, and not written.
static QUIET: AtomicBool = AtomicBool::new(false);
/// How many of the startup lines were warnings.
static WARNINGS: AtomicU64 = AtomicU64::new(0);

/// From now on the startup is silent (`true`), or not any more.
pub fn quiet(on: bool) {
    QUIET.store(on, Relaxed);
}

/// The warnings told during the startup.
pub fn startup_warnings() -> u64 {
    WARNINGS.load(Relaxed)
}

/// Tells the operator something: `note!("server {name} is down")`.
#[macro_export]
macro_rules! note {
    ($($line:tt)*) => { $crate::note::tell(format_args!($($line)*)) };
}

/// Starts the writer. Before that lines are written where they come up, which is right for a
/// process that is starting. (The thread takes over the signal mask of the caller.)
pub fn start_writer() {
    if WRITER.get().is_some() {
        return;
    }
    let (tx, rx) = sync_channel(QUEUE);
    let started = std::thread::Builder::new().name("uniproxy-notes".into()).spawn(move || run(&rx));
    if started.is_ok() {
        let _ = WRITER.set(tx);
    }
}

thread_local! {
    /// Lines told on this thread while [`capture`] runs, for tests.
    static CAPTURED: std::cell::RefCell<Option<Vec<String>>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` on this thread and returns what it told the operator, instead of writing it out.
/// For tests of what a loop on this thread reports.
#[doc(hidden)]
pub fn capture<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    CAPTURED.with(|c| *c.borrow_mut() = Some(Vec::new()));
    let out = f();
    let lines = CAPTURED.with(|c| c.borrow_mut().take()).unwrap_or_default();
    (out, lines)
}

/// Ends the startup: from now on lines are not kept for `show startup-logs`. The process calls
/// it once its listeners are up.
pub fn mark_serving() {
    SERVING.store(true, Relaxed);
}

/// What was told so far is not kept any more: another startup begins.
pub fn begin_startup() {
    if let Ok(mut kept) = STARTUP.lock() {
        kept.clear();
    }
}

/// The lines told during the startup, oldest first. Empty after [`mark_serving`] only if
/// nothing was told before it.
pub fn startup_logs() -> String {
    STARTUP.lock().map(|s| s.clone()).unwrap_or_default()
}

fn keep_startup(line: &str) {
    if SERVING.load(Relaxed) {
        return;
    }
    if let Ok(mut kept) = STARTUP.lock() {
        keep(&mut kept, line);
    }
}

/// Appends `line` to `kept` if it fits in [`STARTUP_LIMIT`]; else says once that lines were
/// dropped.
fn keep(kept: &mut String, line: &str) {
    if kept.len() + line.len() <= STARTUP_LIMIT {
        kept.push_str(line);
    } else if !kept.ends_with(TRUNCATED) && kept.len() + TRUNCATED.len() <= STARTUP_LIMIT {
        kept.push_str(TRUNCATED);
    }
}

const TRUNCATED: &str = "uniproxy: more startup messages than are kept here; see the log\n";

#[doc(hidden)]
pub fn tell(line: fmt::Arguments<'_>) {
    let line = format!("uniproxy: {line}\n");
    keep_startup(&line);
    if !SERVING.load(Relaxed) {
        if line.starts_with("uniproxy: warning: ") {
            WARNINGS.fetch_add(1, Relaxed);
        }
        if QUIET.load(Relaxed) {
            return;
        }
    }
    let kept = CAPTURED.with(|c| match c.borrow_mut().as_mut() {
        Some(lines) => {
            lines.push(line.clone());
            true
        }
        None => false,
    });
    if kept {
        return;
    }
    match WRITER.get() {
        Some(tx) => {
            if tx.try_send(Item::Line(line)).is_err() {
                LOST.fetch_add(1, Relaxed);
            }
        }
        None => put(&line),
    }
}

/// Waits until everything told so far is written, but not for long. Before the process ends.
pub fn flush() {
    let Some(tx) = WRITER.get() else { return };
    let (done, written) = sync_channel(1);
    if tx.try_send(Item::Mark(done)).is_ok() {
        let _ = written.recv_timeout(PATIENCE);
    }
}

fn run(rx: &Receiver<Item>) {
    while let Ok(item) = rx.recv() {
        match item {
            Item::Line(line) => {
                put(&line);
                match LOST.swap(0, Relaxed) {
                    0 => {}
                    n => put(&format!("uniproxy: {n} message(s) lost: stderr is not read fast enough\n")),
                }
            }
            Item::Mark(done) => drop(done.send(())),
        }
    }
}

/// One write, so that the lines of two processes do not mix. Nobody can be told if it fails.
fn put(line: &str) {
    let _ = std::io::stderr().write_all(line.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_startup_buffer_keeps_what_fits_and_says_once_that_more_was_lost() {
        let mut kept = String::new();
        keep(&mut kept, "first\n");
        let line = "x".repeat(1000) + "\n";
        while kept.len() + line.len() <= STARTUP_LIMIT {
            keep(&mut kept, &line);
        }
        let full = kept.len();
        keep(&mut kept, &line);
        keep(&mut kept, &line);
        assert!(kept.starts_with("first\n"));
        assert!(kept.len() <= STARTUP_LIMIT);
        assert_eq!(kept.matches("more startup messages").count(), 1);
        assert!(kept.len() >= full);
    }
}
