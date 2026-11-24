//! Separate test binary: lowers RLIMIT_NOFILE for the whole process.
#![cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]

use std::net::TcpStream;
use std::time::Duration;

use uniproxy_io::sock::{self, ListenOpts};
use uniproxy_io::{Driver, Op};

#[test]
fn accept_reports_emfile_and_does_not_spin() {
    let mut d = Driver::new().unwrap();
    let l = sock::listen("127.0.0.1:0".parse().unwrap(), ListenOpts::default()).unwrap();
    let a = sock::local_addr(&l).unwrap();
    // Connect clients first, while descriptors are still available.
    let _clients: Vec<TcpStream> = (0..2).map(|_| TcpStream::connect(a).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(50));

    // Exhaust the descriptor table: lower the soft limit, then fill it up.
    let mut lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) }, 0);
    lim.rlim_cur = 64;
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) }, 0);
    let mut hogs = Vec::new();
    while let Ok(f) = std::fs::File::open("/dev/null") {
        hogs.push(f);
    }

    d.accept(&l, 1);
    let mut out = Vec::new();
    for _ in 0..50 {
        d.poll(Some(Duration::from_millis(100)), &mut out).unwrap();
        if !out.is_empty() {
            break;
        }
    }
    assert_eq!(out.len(), 1);
    match &out[0].op {
        Op::Accept(Err(e)) => assert_eq!(e.raw_os_error(), Some(libc::EMFILE), "{e}"),
        other => panic!("{other:?}"),
    }

    // No further completions without a new accept() submission.
    out.clear();
    d.poll(Some(Duration::from_millis(100)), &mut out).unwrap();
    assert!(out.is_empty());

    // Free descriptors: the next accept succeeds.
    hogs.clear();
    d.accept(&l, 2);
    out.clear();
    while out.is_empty() {
        d.poll(Some(Duration::from_secs(5)), &mut out).unwrap();
    }
    assert!(matches!(&out[0].op, Op::Accept(Ok(_))), "{:?}", out[0]);
}
