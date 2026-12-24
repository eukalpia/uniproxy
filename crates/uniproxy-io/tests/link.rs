//! The link from a worker to its master (`uniproxy_io::link`): one message, however long, and a
//! master that does not wait longer than it was asked to.

use std::fs::File;
use std::io::Write;
use std::os::fd::{FromRawFd, RawFd};
use std::time::{Duration, Instant};

use uniproxy_io::link::{self, Answers, Missed, Said};

/// A pipe: (the read end for the master, the write end for the worker). Both are closed on drop.
fn pipe() -> (Answers, RawFd) {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: a valid out array of two fds.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: the read end is ours, created just above.
    (Answers::new(unsafe { File::from_raw_fd(fds[0]) }), fds[1])
}

fn close(fd: RawFd) {
    // SAFETY: the write end is ours and not used after this.
    unsafe {
        libc::close(fd);
    }
}

#[test]
fn a_message_larger_than_a_pipe_arrives_whole() {
    // Bigger than any pipe buffer: the worker's write waits for the master to read.
    let text: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let (mut read, write) = pipe();
    let sent = Said::State(text.clone());
    let worker = std::thread::spawn(move || {
        link::send(write, &sent).unwrap();
        close(write);
    });
    let got = read.next(1 << 20, Duration::from_secs(10)).unwrap();
    worker.join().unwrap();
    assert_eq!(got, Said::State(text));
}

#[test]
fn an_answer_bigger_than_the_limit_is_refused_without_reading_it() {
    let (mut read, write) = pipe();
    link::send(write, &Said::State(vec![7u8; 1000])).unwrap();
    let err = read.next(999, Duration::from_secs(5)).unwrap_err().to_string();
    assert!(err.contains("more than 999"), "{err}");
    close(write);
}

#[test]
fn a_worker_that_does_not_answer_is_given_up_within_the_deadline() {
    let (mut read, write) = pipe();
    let started = Instant::now();
    let err = read.next(1 << 20, Duration::from_millis(200)).unwrap_err().to_string();
    assert!(err.contains("did not answer in time"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(2));
    close(write);
}

#[test]
fn a_worker_that_stops_in_the_middle_of_its_answer_is_an_error() {
    let (mut read, write) = pipe();
    // SAFETY: a valid buffer on the write end we own.
    let mut w = unsafe { File::from_raw_fd(write) };
    w.write_all(b"S").unwrap();
    w.write_all(&100u64.to_le_bytes()).unwrap();
    w.write_all(b"only a part").unwrap();
    drop(w);
    let err = read.next(1 << 20, Duration::from_secs(5)).unwrap_err().to_string();
    assert!(err.contains("closed"), "{err}");
}

/// A machine that was asleep, or a worker that was stopped, answers late. The link goes on.
#[test]
fn what_comes_late_is_read_by_the_next_call() {
    let (mut read, write) = pipe();
    // SAFETY: the write end is ours.
    let mut w = unsafe { File::from_raw_fd(write) };
    w.write_all(b"S").unwrap();
    w.write_all(&5u64.to_le_bytes()).unwrap();
    w.write_all(b"he").unwrap();
    assert_eq!(read.next(100, Duration::from_millis(50)), Err(Missed::Late));
    w.write_all(b"llo").unwrap();
    let state = |text: &[u8]| Said::State(text.to_vec());
    let closed = |addr: &str| Said::Closed(addr.parse().unwrap());
    let more = [state(b""), closed("127.0.0.1:80"), state(b"again"), closed("unix:/run/app.sock")];
    more.iter().for_each(|said| link::send(write, said).unwrap());
    for said in [state(b"hello")].iter().chain(&more) {
        assert_eq!(read.next(100, Duration::ZERO).as_ref(), Ok(said), "what is there needs no time");
    }
    assert_eq!(read.next(100, Duration::ZERO), Err(Missed::Late));
}
