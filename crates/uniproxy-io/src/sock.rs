//! Socket creation. Every socket is non-blocking and close-on-exec.

use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use uniproxy_addr::Addr;

use crate::md5::Md5Key;
use crate::sys::{self, cvt, setsockopt_int};
use crate::unix::{self, Access};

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

impl From<OwnedFd> for Sock {
    fn from(fd: OwnedFd) -> Sock {
        Sock(fd)
    }
}

impl AsFd for Sock {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsRawFd for Sock {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// Listener options: they apply to the listening socket itself (set once, before `listen`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenOpts {
    /// Accept queue length passed to `listen(2)`.
    pub backlog: i32,
    /// Let several sockets bind the same address so the kernel spreads connections
    /// (`SO_REUSEPORT`; `SO_REUSEPORT_LB` on FreeBSD).
    pub reuse_port: bool,
    /// IPv6 only (`IPV6_V6ONLY`). `None` is on, as before; `Some(false)` is dual-stack (`v4v6`).
    pub v6only: Option<bool>,
    /// Linux `TCP_DEFER_ACCEPT`, in seconds: accept only once data has arrived.
    pub defer_accept: Option<u32>,
    /// `TCP_FASTOPEN` (Linux: queue length; macOS: on).
    pub tfo_queue: Option<u32>,
    /// `TCP_MAXSEG` set on the listener.
    pub mss: Option<u32>,
    /// `SO_BINDTODEVICE` (Linux).
    pub interface: Option<String>,
    /// The network namespace that it listens in (Linux). `None`: that of the process.
    pub namespace: Option<String>,
    /// `IP_TRANSPARENT` / `IPV6_TRANSPARENT` (Linux, needs CAP_NET_ADMIN).
    pub transparent: bool,
    /// The address need not be one of this machine yet (`IP_FREEBIND`, Linux).
    pub freebind: bool,
    /// Saves the headers of the first packet of each connection (Linux `TCP_SAVE_SYN`), for
    /// [`crate::Driver::saved_syn`].
    pub save_syn: Option<SynFrom>,
    /// The congestion control of the connections (Linux, FreeBSD).
    pub congestion: Option<String>,
    /// Only clients that sign their packets with it are answered (Linux).
    pub md5: Option<Md5Key>,
    /// Who may connect to a unix socket. The other options but `backlog` are for IP.
    pub access: Access,
}

impl Default for ListenOpts {
    fn default() -> Self {
        ListenOpts {
            backlog: 1024,
            reuse_port: false,
            v6only: None,
            defer_accept: None,
            tfo_queue: None,
            mss: None,
            interface: None,
            namespace: None,
            transparent: false,
            freebind: false,
            save_syn: None,
            congestion: None,
            md5: None,
            access: Access::default(),
        }
    }
}

pub use crate::sockopt::SynFrom;

/// Whether the system has IPv6 at all (it may be switched off).
pub fn has_ipv6() -> bool {
    // SAFETY: socket(2) has no memory preconditions.
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return false;
    }
    // SAFETY: `fd` was just returned by socket(2) and belongs to no one else.
    drop(unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) });
    true
}

/// The longest accept queue the kernel allows (Linux `net.core.somaxconn`, macOS / FreeBSD
/// `kern.ipc.somaxconn`). `listen(2)` silently cuts a longer `backlog` down to it, and a burst
/// beyond it is dropped (Linux) or reset (macOS). `None` when it cannot be read.
pub fn max_backlog() -> Option<i32> {
    #[cfg(target_os = "linux")]
    return std::fs::read_to_string("/proc/sys/net/core/somaxconn").ok()?.trim().parse().ok();
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    return sysctl_int(c"kern.ipc.somaxconn");
    #[allow(unreachable_code)]
    None
}

/// A setting of the kernel that is a number.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub(crate) fn sysctl_int(name: &std::ffi::CStr) -> Option<i32> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated; `v` is writable and `len` holds its size; no new
    // value is passed.
    let r = unsafe { libc::sysctlbyname(name.as_ptr(), &mut v as *mut _ as *mut _, &mut len, std::ptr::null_mut(), 0) };
    (r == 0 && len == std::mem::size_of::<libc::c_int>()).then_some(v)
}

/// TCP keep-alive probing of one socket. Unset fields keep the OS default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct KeepAlive {
    /// Idle seconds before the first probe (`TCP_KEEPIDLE`; `TCP_KEEPALIVE` on macOS).
    pub idle: Option<u32>,
    /// Seconds between probes (`TCP_KEEPINTVL`).
    pub interval: Option<u32>,
    /// Unanswered probes before the connection is dropped (`TCP_KEEPCNT`).
    pub count: Option<u32>,
}

/// Options of one connection, whichever side has opened it. (For a connection of ours there is
/// more, see [`ConnectOpts`](crate::connect::ConnectOpts).)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct StreamOpts {
    pub keepalive: Option<KeepAlive>,
    /// Close with a reset: `SO_LINGER` on with a zero timeout.
    pub nolinger: bool,
    /// `TCP_USER_TIMEOUT` in milliseconds (Linux).
    pub user_timeout: Option<u32>,
}

fn family(addr: &SocketAddr) -> libc::c_int {
    if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 }
}

pub(crate) fn new_socket(domain: libc::c_int) -> io::Result<Sock> {
    new_socket_here(domain, libc::SOCK_STREAM)
}

/// The same in the network namespace `name` ([`crate::netns`]), if there is one.
fn new_socket_in(name: Option<&str>, domain: libc::c_int, kind: libc::c_int) -> io::Result<Sock> {
    match name {
        None => new_socket_here(domain, kind),
        Some(name) => crate::netns::socket(name, domain, kind),
    }
}

/// One in the namespace that this thread is in.
pub(crate) fn new_socket_here(domain: libc::c_int, kind: libc::c_int) -> io::Result<Sock> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        let ty = kind | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        // SAFETY: socket(2) has no memory preconditions.
        let fd = cvt(unsafe { libc::socket(domain, ty, 0) })?;
        // SAFETY: `fd` was just created and is owned by nobody else.
        Ok(unsafe { Sock::from_raw(fd) })
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: socket(2) has no memory preconditions.
        let fd = cvt(unsafe { libc::socket(domain, kind, 0) })?;
        // SAFETY: `fd` was just created and is owned by nobody else.
        let s = unsafe { Sock::from_raw(fd) };
        sys::set_nonblock_cloexec(fd)?;
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1)?;
        Ok(s)
    }
}

/// Per-connection options applied to both connected and accepted TCP sockets.
pub(crate) fn prepare_stream(fd: RawFd) -> io::Result<()> {
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)?;
    prepare(fd)
}

/// The same for sockets of every kind.
pub(crate) fn prepare(_fd: RawFd) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    setsockopt_int(_fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1)?;
    Ok(())
}

/// Whether the system spreads the connections to `addr` over several sockets.
pub fn is_spread(addr: Addr) -> bool {
    cfg!(any(target_os = "linux", target_os = "freebsd")) && addr.inet().is_some()
}

/// Listens at `addr` with `count` sockets if the system spreads the connections over them, or
/// else with one.
pub fn open(addr: Addr, count: usize, opts: &ListenOpts) -> io::Result<Vec<Sock>> {
    let addr = match addr {
        Addr::Ip(a) => a,
        Addr::Unix(a) => return Ok(vec![unix::listen(a, opts)?]),
    };
    let opts = ListenOpts { reuse_port: is_spread(addr.into()), ..opts.clone() };
    let mut socks = vec![listen(addr, opts.clone())?];
    if opts.reuse_port {
        // Port 0 has become a port, which must be the same for all.
        let addr = sys::inet_to(&name_of(&socks[0])?.0)?;
        for _ in 1..count {
            socks.push(listen(addr, opts.clone())?);
        }
    }
    Ok(socks)
}

/// Creates a bound, listening socket.
pub fn listen(addr: SocketAddr, opts: ListenOpts) -> io::Result<Sock> {
    let s = new_socket_in(opts.namespace.as_deref(), family(&addr), libc::SOCK_STREAM)?;
    let fd = s.as_raw_fd();
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    prepare_bind(fd, &addr, &opts)?;
    if let Some(mss) = opts.mss {
        crate::sockopt::set_mss(fd, mss)?;
    }
    if let Some(secs) = opts.defer_accept {
        crate::sockopt::set_defer_accept(fd, secs)?;
    }
    if let Some(from) = opts.save_syn {
        crate::sockopt::set_save_syn(fd, from)?;
    }
    if let Some(name) = &opts.congestion {
        crate::sockopt::set_congestion(fd, name)?;
    }
    if let Some(key) = &opts.md5 {
        crate::md5::sign_for_all(fd, key, addr.is_ipv6(), opts.v6only == Some(false))?;
    }
    let (storage, len) = sys::inet_from(&addr);
    // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
    cvt(unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) })?;
    // SAFETY: listen(2) has no memory preconditions.
    cvt(unsafe { libc::listen(fd, opts.backlog) })?;
    // After listen: macOS refuses TCP_FASTOPEN on a socket that is not listening yet.
    if let Some(q) = opts.tfo_queue {
        crate::sockopt::set_tfo_listen(fd, q)?;
    }
    Ok(s)
}

/// The options that say what `bind` to `addr` means.
fn prepare_bind(fd: RawFd, addr: &SocketAddr, opts: &ListenOpts) -> io::Result<()> {
    if opts.reuse_port {
        #[cfg(target_os = "freebsd")]
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT_LB, 1)?;
        #[cfg(not(target_os = "freebsd"))]
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    }
    if addr.is_ipv6() {
        // Explicit: dual-stack behaviour differs by OS default. On unless `v4v6`.
        crate::sockopt::set_v6only(fd, opts.v6only.unwrap_or(true))?;
    }
    if let Some(name) = &opts.interface {
        crate::sockopt::bind_to_device(fd, name)?;
    }
    if opts.transparent {
        crate::sockopt::set_transparent(fd, addr.is_ipv6())?;
    }
    if opts.freebind {
        crate::sockopt::set_freebind(fd, addr.is_ipv6())?;
    }
    Ok(())
}

/// Creates an unconnected TCP socket of `addr`'s family, with `TCP_NODELAY`.
pub fn tcp_for(addr: &SocketAddr) -> io::Result<Sock> {
    let s = new_socket(family(addr))?;
    prepare_stream(s.as_raw_fd())?;
    Ok(s)
}

/// The same in the network namespace `name`. Without the options, which take rights that the thread there may
/// not have.
pub(crate) fn raw_tcp_in(name: &str, addr: &SocketAddr) -> io::Result<Sock> {
    new_socket_in(Some(name), family(addr), libc::SOCK_STREAM)
}

/// A UDP socket of `addr`'s family that is not bound to anything yet.
pub(crate) fn for_datagrams(addr: &SocketAddr) -> io::Result<Sock> {
    new_socket_here(family(addr), libc::SOCK_DGRAM)
}

/// A UDP socket that exchanges datagrams with `addr` only: the kernel drops what others send.
/// Its port is new and picked by the system.
pub fn udp_to(addr: &SocketAddr) -> io::Result<Sock> {
    let any: SocketAddr = if addr.is_ipv4() { ([0u8; 4], 0).into() } else { ([0u16; 8], 0).into() };
    let s = std::net::UdpSocket::bind(any)?; // the standard library makes it close-on-exec
    s.connect(addr)?;
    s.set_nonblocking(true)?;
    Ok(Sock(s.into()))
}

/// A UDP socket that takes the datagrams sent to `addr`, from anybody. IPv6 only, unless
/// `v6only` is false.
pub fn udp_at(addr: &SocketAddr, v6only: bool) -> io::Result<Sock> {
    udp_with(addr, &ListenOpts { v6only: Some(v6only), ..ListenOpts::default() })
}

/// Takes the datagrams sent to `addr` with `count` sockets if the system spreads the senders over
/// them, or else with one. Of `opts` count those that are not for TCP.
pub fn udp_open(addr: SocketAddr, count: usize, opts: &ListenOpts) -> io::Result<Vec<Sock>> {
    let opts = ListenOpts { reuse_port: count > 1 && is_spread(addr.into()), ..opts.clone() };
    let mut socks = vec![udp_with(&addr, &opts)?];
    if opts.reuse_port {
        // Port 0 has become a port, which must be the same for all.
        let addr = sys::inet_to(&name_of(&socks[0])?.0)?;
        for _ in 1..count {
            socks.push(udp_with(&addr, &opts)?);
        }
    }
    Ok(socks)
}

fn udp_with(addr: &SocketAddr, opts: &ListenOpts) -> io::Result<Sock> {
    let s = new_socket_in(opts.namespace.as_deref(), family(addr), libc::SOCK_DGRAM)?;
    let fd = s.as_raw_fd();
    prepare_bind(fd, addr, opts)?;
    crate::datagrams::tell_where_to(&s, addr.is_ipv6())?;
    // Room for a burst. A system that does not give so much gives what it can, or its default.
    let _ = setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, DATAGRAM_ROOM);
    let (storage, len) = sys::inet_from(addr);
    // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
    cvt(unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) })?;
    Ok(s)
}

/// Bytes of datagrams that may wait in the kernel.
const DATAGRAM_ROOM: libc::c_int = 1 << 20;

/// Whether `s` is a socket for datagrams.
pub(crate) fn is_datagram(s: &impl AsRawFd) -> bool {
    sys::getsockopt_int(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_TYPE).is_ok_and(|kind| kind == libc::SOCK_DGRAM)
}

/// Applies the options that do not depend on who has opened the connection.
pub(crate) fn apply_stream(s: &Sock, opts: &StreamOpts) -> io::Result<()> {
    let fd = s.as_raw_fd();
    if let Some(ka) = &opts.keepalive {
        crate::sockopt::set_keepalive(fd, ka)?;
    }
    if opts.nolinger {
        crate::sockopt::set_nolinger(fd)?;
    }
    if let Some(ms) = opts.user_timeout {
        crate::sockopt::set_user_timeout(fd, ms)?;
    }
    Ok(())
}

/// The options of an accepted TCP connection.
pub fn prepare_accepted(s: &Sock, opts: &StreamOpts) -> io::Result<()> {
    apply_stream(s, opts)?;
    crate::sockbuf::apply_client(s.as_raw_fd())
}

/// Whether a connected socket is silent and open: nothing to read, no end of stream, no error.
/// Takes nothing from the socket and does not wait.
pub fn is_quiet(s: &Sock) -> bool {
    let mut byte = 0u8;
    loop {
        // SAFETY: `byte` is one writable byte, and its size is passed.
        let r = unsafe { libc::recv(s.as_raw_fd(), (&mut byte as *mut u8).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
        if r >= 0 {
            return false; // the peer closed (0), or sent something nobody asked for
        }
        match io::Error::last_os_error().kind() {
            io::ErrorKind::Interrupted => {}
            kind => return kind == io::ErrorKind::WouldBlock,
        }
    }
}

/// The IP address a socket is bound to.
pub fn local_addr(s: &Sock) -> io::Result<SocketAddr> {
    sys::sockaddr_to(&name_of(s)?.0)
}

/// The address a socket is bound to. `None` for a unix socket without a name, as those of clients
/// are.
pub fn bound_to(s: &Sock) -> Option<Addr> {
    let (storage, len) = name_of(s).ok()?;
    sys::unix_to(&storage, len).map(Addr::Unix).or_else(|| sys::sockaddr_to(&storage).ok().map(Addr::Ip))
}

/// The address with which [`open`] and [`udp_open`] would bind such a socket. (`bound_to` gives an IPv4 address
/// for one that is written as an IPv6 address.)
pub(crate) fn bound_as(s: &Sock) -> Option<Addr> {
    let (storage, len) = name_of(s).ok()?;
    sys::unix_to(&storage, len).map(Addr::Unix).or_else(|| sys::inet_to(&storage).ok().map(Addr::Ip))
}

fn name_of(s: &Sock) -> io::Result<(libc::sockaddr_storage, libc::socklen_t)> {
    let mut storage = sys::zeroed_storage();
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `storage`/`len` are valid for writes of the advertised size.
    cvt(unsafe { libc::getsockname(s.as_raw_fd(), &mut storage as *mut _ as *mut libc::sockaddr, &mut len) })?;
    Ok((storage, len))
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
    shutdown(s, libc::SHUT_WR)
}

/// Ends the connection in both directions: the peer reads EOF, and so does whoever receives from
/// this socket, also if they wait already.
pub fn shutdown_both(s: &Sock) -> io::Result<()> {
    shutdown(s, libc::SHUT_RDWR)
}

fn shutdown(s: &Sock, how: libc::c_int) -> io::Result<()> {
    shutdown_fd(s.as_raw_fd(), how)
}

pub(crate) fn shutdown_fd(fd: RawFd, how: libc::c_int) -> io::Result<()> {
    // SAFETY: shutdown(2) has no memory preconditions.
    match cvt(unsafe { libc::shutdown(fd, how) }) {
        Ok(_) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::OwnedFd;
    use std::time::{Duration, Instant};

    /// Waits for what the peer just did to arrive.
    fn until_quiet(s: &Sock, want: bool) {
        let t = Instant::now();
        while is_quiet(s) != want {
            assert!(t.elapsed() < Duration::from_secs(5), "still {}", !want);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_socket_is_quiet_until_the_peer_sends_or_closes() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let ours = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut peer, _) = l.accept().unwrap();
        let mut reader = ours.try_clone().unwrap();
        let ours = Sock(OwnedFd::from(ours));
        assert!(is_quiet(&ours));
        peer.write_all(b"x").unwrap();
        until_quiet(&ours, false);
        let mut b = [0u8; 1];
        reader.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"x", "peeking took nothing");
        assert!(is_quiet(&ours));
        drop(peer);
        until_quiet(&ours, false);
    }
}
