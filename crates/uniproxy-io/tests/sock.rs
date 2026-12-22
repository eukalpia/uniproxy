#![cfg(unix)]

use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use uniproxy_io::sock::{self, ListenOpts};

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[test]
fn listen_on_port_zero_gets_real_port() {
    let s = sock::listen(addr("127.0.0.1:0"), ListenOpts::default()).unwrap();
    assert_ne!(sock::local_addr(&s).unwrap().port(), 0);
}

#[test]
fn listen_ipv6_works() {
    let s = sock::listen(addr("[::1]:0"), ListenOpts::default()).unwrap();
    let a = sock::local_addr(&s).unwrap();
    assert!(a.is_ipv6());
    assert_ne!(a.port(), 0);
}

#[test]
fn accepts_std_client_connection() {
    let s = sock::listen(addr("127.0.0.1:0"), ListenOpts::default()).unwrap();
    let a = sock::local_addr(&s).unwrap();
    std::net::TcpStream::connect(a).unwrap();
}

#[test]
fn two_listeners_same_port_with_reuse_port() {
    let opts = ListenOpts { reuse_port: true, ..ListenOpts::default() };
    let a = sock::listen(addr("127.0.0.1:0"), opts.clone()).unwrap();
    let port = sock::local_addr(&a).unwrap().port();
    let b = sock::listen(addr(&format!("127.0.0.1:{port}")), opts);
    assert!(b.is_ok(), "{b:?}");
}

#[test]
fn second_listener_without_reuse_port_fails_addr_in_use() {
    let a = sock::listen(addr("127.0.0.1:0"), ListenOpts::default()).unwrap();
    let port = sock::local_addr(&a).unwrap().port();
    let err = sock::listen(addr(&format!("127.0.0.1:{port}")), ListenOpts::default()).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
}

fn assert_nonblocking_cloexec(fd: i32) {
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(fl & libc::O_NONBLOCK != 0, "not nonblocking");
    let fdfl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(fdfl & libc::FD_CLOEXEC != 0, "not cloexec");
}

#[test]
fn sockets_are_nonblocking_and_cloexec() {
    let l = sock::listen(addr("127.0.0.1:0"), ListenOpts::default()).unwrap();
    assert_nonblocking_cloexec(l.as_raw_fd());
    let c = sock::tcp_for(&addr("127.0.0.1:1")).unwrap();
    assert_nonblocking_cloexec(c.as_raw_fd());
    let c6 = sock::tcp_for(&addr("[::1]:1")).unwrap();
    assert_nonblocking_cloexec(c6.as_raw_fd());
}

#[test]
fn tcp_for_sets_nodelay() {
    let c = sock::tcp_for(&addr("127.0.0.1:1")).unwrap();
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            c.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &mut v as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    assert_eq!(r, 0);
    assert_ne!(v, 0);
}
