//! Socket creation. Every socket is non-blocking and close-on-exec.

use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::sys::{self, cvt, setsockopt_int};

/// An owned socket. Closing happens on drop; deregister it from its driver first.
#[derive(Debug)]
pub struct Sock(OwnedFd);

impl Sock {
    /// Takes ownership of `fd`.
    ///
    /// # Safety
    /// `fd` must be an open socket that nothing else owns.
    pub(crate) unsafe fn from_raw(fd: RawFd) -> Sock {
        // SAFETY: forwarded to the caller.
        Sock(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

impl Sock {
    /// Another handle on the same socket (`dup`, close-on-exec).
    pub fn try_clone(&self) -> io::Result<Sock> {
        // SAFETY: F_DUPFD_CLOEXEC on an fd we own returns a new fd we then own.
        let fd = unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor owned by nobody else.
        Ok(unsafe { Sock::from_raw(fd) })
    }
}

impl AsRawFd for Sock {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// Listener options.
#[derive(Debug, Clone, Copy)]
pub struct ListenOpts {
    /// Accept queue length passed to `listen(2)`.
    pub backlog: i32,
    /// Let several sockets bind the same address so the kernel spreads connections
    /// (`SO_REUSEPORT`; `SO_REUSEPORT_LB` on FreeBSD).
    pub reuse_port: bool,
}

impl Default for ListenOpts {
    fn default() -> Self {
        ListenOpts { backlog: 1024, reuse_port: false }
    }
}

fn family(addr: &SocketAddr) -> libc::c_int {
    if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 }
}

fn new_socket(domain: libc::c_int) -> io::Result<Sock> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        let ty = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        // SAFETY: socket(2) has no memory preconditions.
        let fd = cvt(unsafe { libc::socket(domain, ty, 0) })?;
        // SAFETY: `fd` was just created and is owned by nobody else.
        Ok(unsafe { Sock::from_raw(fd) })
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: socket(2) has no memory preconditions.
        let fd = cvt(unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) })?;
        // SAFETY: `fd` was just created and is owned by nobody else.
        let s = unsafe { Sock::from_raw(fd) };
        sys::set_nonblock_cloexec(fd)?;
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1)?;
        Ok(s)
    }
}

/// Per-connection options applied to both connected and accepted sockets.
pub(crate) fn prepare_stream(fd: RawFd) -> io::Result<()> {
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)?;
    #[cfg(target_os = "macos")]
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1)?;
    Ok(())
}

/// Creates a bound, listening socket.
pub fn listen(addr: SocketAddr, opts: ListenOpts) -> io::Result<Sock> {
    let s = new_socket(family(&addr))?;
    let fd = s.as_raw_fd();
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    if opts.reuse_port {
        #[cfg(target_os = "freebsd")]
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT_LB, 1)?;
        #[cfg(not(target_os = "freebsd"))]
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    }
    if addr.is_ipv6() {
        // Explicit v6-only: dual-stack behaviour differs by OS default.
        setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    }
    let (storage, len) = sys::sockaddr_from(&addr);
    // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
    cvt(unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) })?;
    // SAFETY: listen(2) has no memory preconditions.
    cvt(unsafe { libc::listen(fd, opts.backlog) })?;
    Ok(s)
}

/// Creates an unconnected TCP socket of `addr`'s family, with `TCP_NODELAY`.
pub fn tcp_for(addr: &SocketAddr) -> io::Result<Sock> {
    let s = new_socket(family(addr))?;
    prepare_stream(s.as_raw_fd())?;
    Ok(s)
}

/// The address a socket is bound to.
pub fn local_addr(s: &Sock) -> io::Result<SocketAddr> {
    let mut storage = sys::zeroed_storage();
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `storage`/`len` are valid for writes of the advertised size.
    cvt(unsafe { libc::getsockname(s.as_raw_fd(), &mut storage as *mut _ as *mut libc::sockaddr, &mut len) })?;
    sys::sockaddr_to(&storage)
}

/// The address of the connected peer.
pub fn peer_addr(s: &Sock) -> io::Result<SocketAddr> {
    let mut storage = sys::zeroed_storage();
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `storage`/`len` are valid for writes of the advertised size.
    cvt(unsafe { libc::getpeername(s.as_raw_fd(), &mut storage as *mut _ as *mut libc::sockaddr, &mut len) })?;
    sys::sockaddr_to(&storage)
}

/// Sends FIN: the peer reads EOF, while this side can still receive.
/// A socket the peer already reset (`ENOTCONN`) counts as done.
pub fn shutdown_write(s: &Sock) -> io::Result<()> {
    // SAFETY: shutdown(2) has no memory preconditions.
    match cvt(unsafe { libc::shutdown(s.as_raw_fd(), libc::SHUT_WR) }) {
        Ok(_) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => Ok(()),
        Err(e) => Err(e),
    }
}
