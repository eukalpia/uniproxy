//! What the process tells its operator on stderr: a server that went down, a certificate that
//! came, a reload that failed.
//!
//! Such a line must not be able to stop the proxy. `eprintln!` is: it panics when nobody reads
//! stderr any more (a log daemon that was restarted), and it waits when the reader is slow, on
//! an event loop together with all of its connections. So the lines go through a queue to a
//! thread of their own. What does not fit is lost, and the next line says how many were.

use std::fmt;
use std::io::Write;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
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

#[doc(hidden)]
pub fn tell(line: fmt::Arguments<'_>) {
    let line = format!("uniproxy: {line}\n");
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
