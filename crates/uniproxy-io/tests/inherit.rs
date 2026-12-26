//! What a new process has of the one that starts it. A program of its own: a process that is just being
//! started has copies of everything for a moment, and other tests look who has what.

use std::os::fd::{AsRawFd, RawFd};
use std::process::Command;

use uniproxy_io::inherit::{self, Place, spawn_with};
use uniproxy_io::sock::ListenOpts;

#[test]
fn a_new_process_has_what_it_was_given_and_nothing_else() {
    let any = Place::Stream("127.0.0.1:0".parse().unwrap());
    let [given, kept] = [(); 2].map(|()| inherit::open(any, 1, &ListenOpts::default()).unwrap().remove(0));
    let (_read, write) = inherit::ready_pipe().unwrap();
    let has = |fds: Vec<RawFd>, fd: RawFd| {
        let mut look = Command::new("/bin/sh");
        look.args(["-c", &format!("test -e /dev/fd/{fd}")]);
        spawn_with(&mut look, fds).unwrap().wait().unwrap().success()
    };
    let (given, kept, write) = (given.as_raw_fd(), kept.as_raw_fd(), write.as_raw_fd());
    assert_eq!([given, kept, write].map(|fd| has(vec![given], fd)), [true, false, false]);
    assert_eq!([given, kept, write].map(|fd| has(vec![kept, write], fd)), [false, true, true]);
    assert!(spawn_with(&mut Command::new("/bin/sh"), vec![99_999]).is_err(), "there is no such descriptor");
}
