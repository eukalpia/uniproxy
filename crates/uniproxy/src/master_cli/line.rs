//! The line between the master and a worker: the master sends the connections on it that commands for the worker come
//! on, and the worker says on it, before it serves or gives up, what it has told its operator so far.

use std::io::Read;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, Once, PoisonError};
use std::time::Duration;

use uniproxy_admin::HELLO;
use uniproxy_io::ferry::{Ferry, LONGEST};
use uniproxy_rt::note;

/// Tells a worker the descriptor of its end.
pub(crate) const ENV: &str = "UNIPROXY_MASTER_LINE";

/// Says that a worker is to end at once.
const END: u8 = b'0';

/// The most that is kept of what a worker has said.
const LOG: usize = 64 * 1024;

/// How long a worker has to take a connection.
const TAKE: Duration = Duration::from_secs(5);

/// This process's end, if it is a worker whose master takes commands.
static OURS: Mutex<Option<Ferry>> = Mutex::new(None);

fn ours() -> std::sync::MutexGuard<'static, Option<Ferry>> {
    static FOUND: Once = Once::new();
    let mut ours = OURS.lock().unwrap_or_else(PoisonError::into_inner);
    FOUND.call_once(|| *ours = std::env::var(ENV).ok().and_then(|fd| Ferry::adopt(fd.parse().ok()?)));
    ours
}

/// Whether the master may send commands.
pub(crate) fn is_here() -> bool {
    ours().is_some()
}

/// The end of this worker, for the thread that answers.
pub(crate) fn take() -> Option<Ferry> {
    ours().as_ref()?.try_clone().ok()
}

/// Whether the master has said that this worker, which is stopping, is not to wait for its clients. (Nobody else reads
/// the line by then.)
pub(crate) fn is_hurried() -> bool {
    let mut room = [0; 1];
    ours().as_ref().is_some_and(|line| line.recv(&mut room).is_ok_and(|(n, _)| room[..n] == [END]))
}

/// Tells a worker that is stopping so.
pub(crate) fn hurry(line: &Ferry) {
    let _ = line.send(&[END], &[]);
}

/// Gives the master what this process has said since its start. It does not wait: what does not fit is lost.
pub(crate) fn report() {
    if let Some(line) = &*ours() {
        send_log(line, &note::startup_logs());
    }
}

fn send_log(line: &Ferry, log: &str) {
    log.as_bytes().chunks(LONGEST).take(LOG / LONGEST).all(|piece| line.send(piece, &[]).is_ok());
}

/// What the worker at the other end has said. Does not wait.
pub(crate) fn heard(line: &Ferry) -> String {
    let (mut said, mut room) = (Vec::new(), [0; LONGEST]);
    // (Sockets that come with it are closed.)
    while said.len() < LOG
        && let Ok((n @ 1.., _)) = line.recv(&mut room)
    {
        said.extend_from_slice(&room[..n]);
    }
    String::from_utf8_lossy(&said).into_owned()
}

/// A connection to the worker at the other end of `line`, for commands at the highest level.
pub(super) fn connect(line: &Ferry) -> std::io::Result<UnixStream> {
    let (mut ours, its) = UnixStream::pair()?;
    its.set_nonblocking(true)?;
    line.send(&[HELLO], &[its.as_fd()])?;
    // It is kept here until the worker has it: a socket that is nowhere but in a message is not safe on every system.
    ours.set_read_timeout(Some(TAKE))?;
    ours.read_exact(&mut [0])?;
    drop(its);
    Ok(ours)
}

/// The number of the descriptor, for [`ENV`].
pub(crate) fn number(its: &Ferry) -> std::os::fd::RawFd {
    its.as_raw_fd()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uniproxy_io::ferry;

    #[test]
    fn what_a_worker_said_arrives_up_to_a_limit() {
        let (master, worker) = ferry::pair().unwrap();
        assert_eq!(heard(&master), "");
        let log = "uniproxy: warning: слово\n".repeat(400);
        send_log(&worker, &log);
        assert_eq!(heard(&master), log);
        send_log(&worker, &"x".repeat(LOG * 3));
        assert!(heard(&master).len() <= LOG);
        drop(worker);
        assert_eq!(heard(&master), "", "a worker that has gone says nothing");
    }

    #[test]
    fn a_worker_that_has_gone_takes_no_connection() {
        let (master, worker) = ferry::pair().unwrap();
        drop(worker);
        assert!(connect(&master).is_err());
    }
}
