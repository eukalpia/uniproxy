//! Socket options, one safe wrapper per `setsockopt` (every `unsafe` block has a SAFETY note).
//! An option the OS does not have fails with `ErrorKind::Unsupported`; the caller turns that
//! into a configuration error instead of skipping the option.

use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;

use crate::sock::KeepAlive;
use crate::sys::{self, cvt, setsockopt_int};

/// The error for an option this OS does not have.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn unsupported(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("{what} is not supported on this system"))
}

fn secs(v: u32) -> libc::c_int {
    i32::try_from(v).unwrap_or(i32::MAX)
}

/// `SO_KEEPALIVE`, and the probe timing when given. macOS names the idle time `TCP_KEEPALIVE`.
pub(crate) fn set_keepalive(fd: RawFd, ka: &KeepAlive) -> io::Result<()> {
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    if let Some(idle) = ka.idle {
        #[cfg(target_os = "macos")]
        let opt = libc::TCP_KEEPALIVE;
        #[cfg(not(target_os = "macos"))]
        let opt = libc::TCP_KEEPIDLE;
        setsockopt_int(fd, libc::IPPROTO_TCP, opt, secs(idle))?;
    }
    if let Some(interval) = ka.interval {
        setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, secs(interval))?;
    }
    if let Some(count) = ka.count {
        setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, secs(count))?;
    }
    Ok(())
}

/// `SO_LINGER` on with a zero timeout: close sends RST and drops unsent data.
pub(crate) fn set_nolinger(fd: RawFd) -> io::Result<()> {
    let l = libc::linger { l_onoff: 1, l_linger: 0 };
    sys::setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_LINGER, &l)
}

/// `TCP_USER_TIMEOUT` in milliseconds (Linux only).
pub(crate) fn set_user_timeout(fd: RawFd, ms: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, secs(ms));
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, ms);
        Err(unsupported("tcp-ut"))
    }
}

/// `TCP_CONGESTION`: the algorithm that decides how fast to send (Linux, FreeBSD).
pub(crate) fn set_congestion(fd: RawFd, name: &str) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    return sys::setsockopt_bytes(fd, libc::IPPROTO_TCP, libc::TCP_CONGESTION, name.as_bytes()).map_err(|e| {
        let why = match e.raw_os_error() {
            Some(libc::ENOENT | libc::ESRCH) => "this system does not have it",
            Some(libc::EPERM) => "it is for processes with CAP_NET_ADMIN only",
            _ => return e,
        };
        // (Nothing is missing here that was there before.)
        let kind = if e.raw_os_error() == Some(libc::EPERM) { io::ErrorKind::PermissionDenied } else { io::ErrorKind::Unsupported };
        io::Error::new(kind, format!("congestion_control {name}: {why}"))
    });
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        let _ = (fd, name);
        Err(unsupported("congestion_control"))
    }
}

/// `TCP_DEFER_ACCEPT` in seconds (Linux only): accept only once data arrives.
pub(crate) fn set_defer_accept(fd: RawFd, secs_wait: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT, secs(secs_wait));
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, secs_wait);
        Err(unsupported("defer-accept"))
    }
}

/// From where on a listener saves the headers of the first packets of its connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SynFrom {
    Ip = 1,
    Ethernet = 2,
}

/// `TCP_SAVE_SYN` (Linux only).
pub(crate) fn set_save_syn(fd: RawFd, from: SynFrom) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_SAVE_SYN, from as libc::c_int);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, from);
        Err(unsupported("tcp-ss"))
    }
}

/// Server-side TCP Fast Open queue. Linux: the queue length. macOS: an on/off switch.
pub(crate) fn set_tfo_listen(fd: RawFd, queue: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, secs(queue));
    #[cfg(target_os = "macos")]
    {
        let _ = queue;
        setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, 1)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (fd, queue);
        Err(unsupported("tfo"))
    }
}

/// Client-side TCP Fast Open: data sent with the SYN on the next connect (Linux only).
pub(crate) fn set_tfo_connect(fd: RawFd) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT, 1);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        Err(unsupported("tfo (client side)"))
    }
}

/// `TCP_MAXSEG` on a listener: the segment size it advertises. Linux only: macOS accepts
/// TCP_MAXSEG only on a connected socket, where it can merely lower the value.
pub(crate) fn set_mss(fd: RawFd, mss: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, secs(mss));
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, mss);
        Err(unsupported("mss on a listener"))
    }
}

/// `IPV6_V6ONLY`. Only meaningful on an IPv6 socket.
pub(crate) fn set_v6only(fd: RawFd, on: bool) -> io::Result<()> {
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, on as libc::c_int)
}

/// `SO_BINDTODEVICE`: the socket only sees traffic of one interface (Linux; needs
/// CAP_NET_RAW on most kernels).
pub(crate) fn bind_to_device(fd: RawFd, name: &str) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let mut v = name.as_bytes().to_vec();
        v.push(0);
        if v.len() > libc::IFNAMSIZ {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("interface name {name} is too long")));
        }
        sys::setsockopt_bytes(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, &v)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, name);
        Err(unsupported("interface"))
    }
}

/// `IP_TRANSPARENT` (IPv4) or `IPV6_TRANSPARENT` (IPv6), Linux only. Needs CAP_NET_ADMIN.
pub(crate) fn set_transparent(fd: RawFd, v6: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return match v6 {
        true => setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT, 1),
        false => setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TRANSPARENT, 1),
    };
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, v6);
        Err(unsupported("transparent"))
    }
}

/// `IP_FREEBIND` or `IPV6_FREEBIND` (Linux only): the socket may be bound to an address that this machine
/// does not have. Connections come when it has it.
pub(crate) fn set_freebind(fd: RawFd, v6: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return match v6 {
        true => setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_FREEBIND, 1),
        false => setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_FREEBIND, 1),
    };
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, v6);
        Err(unsupported("an address that this machine does not have"))
    }
}

/// `IP_LOCAL_PORT_RANGE` (Linux 6.3): the ports that the system chooses from for this socket.
pub(crate) fn set_port_range(fd: RawFd, first: u16, last: u16) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // Linux uapi value (the libc crate does not have it); the last port in the high half.
        const IP_LOCAL_PORT_RANGE: libc::c_int = 51;
        let range = u32::from(last) << 16 | u32::from(first);
        setsockopt_int(fd, libc::IPPROTO_IP, IP_LOCAL_PORT_RANGE, range as libc::c_int).map_err(|e| match e.raw_os_error() {
            Some(libc::ENOPROTOOPT) => io::Error::new(io::ErrorKind::Unsupported, "a range of source ports takes Linux 6.3 or later"),
            _ => e,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, first, last);
        Err(unsupported("a range of source ports"))
    }
}

/// Binds a socket to the address from which it will connect.
pub(crate) fn bind_source(fd: RawFd, addr: &SocketAddr) -> io::Result<()> {
    if addr.port() != 0 {
        // The port may still be waiting after an earlier connection, or serve one to another place.
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    }
    #[cfg(target_os = "linux")]
    if addr.port() == 0 {
        // The port is chosen when it connects: connections to different servers can share one, and
        // there are not only as many of them as there are ports. (Not in a kernel before 4.2.)
        let _ = setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, 1);
    }
    let (storage, len) = sys::inet_from(addr);
    // SAFETY: `storage` holds a valid sockaddr of `len` bytes for the duration of the call.
    cvt(unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, len) }).map(drop)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd;

    use crate::connect::{ConnectOpts, socket_for};
    use crate::sock::{self, KeepAlive, ListenOpts, StreamOpts};

    fn v4() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    fn read(fd: i32, level: i32, opt: i32) -> i32 {
        crate::sys::getsockopt_int(fd, level, opt).expect("getsockopt")
    }

    #[test]
    fn keepalive_values_are_read_back() {
        let s = sock::tcp_for(&v4()).unwrap();
        let ka = KeepAlive { idle: Some(120), interval: Some(15), count: Some(4) };
        sock::apply_stream(&s, &StreamOpts { keepalive: Some(ka), ..Default::default() }).unwrap();
        let fd = s.as_raw_fd();
        // BSD reports the flag bit (8), Linux 1: non-zero is the portable check.
        assert_ne!(read(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
        #[cfg(target_os = "linux")]
        assert_eq!(read(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE), 120);
        #[cfg(target_os = "macos")]
        assert_eq!(read(fd, libc::IPPROTO_TCP, libc::TCP_KEEPALIVE), 120);
        assert_eq!(read(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 15);
        assert_eq!(read(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT), 4);
    }

    #[test]
    fn keepalive_without_values_only_enables_it() {
        let s = sock::tcp_for(&v4()).unwrap();
        sock::apply_stream(&s, &StreamOpts { keepalive: Some(KeepAlive::default()), ..Default::default() }).unwrap();
        assert_ne!(read(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    }

    #[test]
    fn nolinger_sets_linger_on_with_zero_timeout() {
        let s = sock::tcp_for(&v4()).unwrap();
        sock::apply_stream(&s, &StreamOpts { nolinger: true, ..Default::default() }).unwrap();
        let mut l = libc::linger { l_onoff: 0, l_linger: 99 };
        let mut len = std::mem::size_of::<libc::linger>() as libc::socklen_t;
        // SAFETY: `l`/`len` are valid for writes of the advertised size.
        let r = unsafe {
            libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, (&mut l as *mut libc::linger).cast(), &mut len)
        };
        assert_eq!(r, 0);
        assert_eq!((l.l_onoff, l.l_linger), (1, 0));
    }

    #[test]
    fn v6only_is_on_by_default_and_off_for_v4v6() {
        // The wildcard address: Linux reports a socket bound to one IPv6 address as v6only
        // whatever it was set to, so only `[::]` shows the option.
        let a: SocketAddr = "[::]:0".parse().unwrap();
        let on = sock::listen(a, ListenOpts::default()).unwrap();
        assert_eq!(read(on.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY), 1);
        let off = sock::listen(a, ListenOpts { v6only: Some(false), ..ListenOpts::default() }).unwrap();
        assert_eq!(read(off.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY), 0);
    }

    #[test]
    fn backlog_makes_the_listener_accepting() {
        let s = sock::listen(v4(), ListenOpts { backlog: 7, ..ListenOpts::default() }).unwrap();
        // macOS has no SO_ACCEPTCONN query; there listen(2) succeeding is the check.
        #[cfg(target_os = "linux")]
        assert_eq!(read(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ACCEPTCONN), 1);
        #[cfg(not(target_os = "linux"))]
        let _ = s;
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mss_is_applied_to_the_listener() {
        let s = sock::listen(v4(), ListenOpts { mss: Some(536), ..ListenOpts::default() }).unwrap();
        // Linux reports the configured value on a listening socket.
        assert_eq!(read(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_MAXSEG), 536);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn mss_on_a_listener_is_unsupported_elsewhere() {
        // macOS lets TCP_MAXSEG only lower an already connected socket's segment size.
        let e = sock::listen(v4(), ListenOpts { mss: Some(536), ..ListenOpts::default() }).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn defer_accept_is_read_back_on_linux() {
        let s = sock::listen(v4(), ListenOpts { defer_accept: Some(3), ..ListenOpts::default() }).unwrap();
        assert_eq!(read(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT), 3);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn defer_accept_is_unsupported_elsewhere() {
        let e = sock::listen(v4(), ListenOpts { defer_accept: Some(3), ..ListenOpts::default() }).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
    }

    #[test]
    fn tfo_queue_is_accepted_on_the_listener() {
        // Linux: TCP_FASTOPEN holds the queue length. macOS: TCP_FASTOPEN is an on/off flag.
        let s = sock::listen(v4(), ListenOpts { tfo_queue: Some(16), ..ListenOpts::default() }).unwrap();
        #[cfg(target_os = "linux")]
        assert_eq!(read(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_FASTOPEN), 16);
        #[cfg(not(target_os = "linux"))]
        let _ = s;
    }

    /// What a socket has under `TCP_CONGESTION`.
    #[cfg(target_os = "linux")]
    fn congestion(fd: i32) -> String {
        let (mut name, mut len) = ([0u8; 16], 16);
        // SAFETY: `name` is writable for `len` bytes, and `len` for one number.
        let r = unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_CONGESTION, name.as_mut_ptr().cast(), &mut len) };
        assert_eq!(r, 0);
        String::from_utf8(name.iter().copied().take_while(|&b| b != 0).collect()).unwrap()
    }

    /// (Every Linux has reno, and anybody may take it.)
    #[cfg(target_os = "linux")]
    #[test]
    fn the_congestion_control_is_the_one_that_is_named() {
        let s = socket_for(v4().into(), &ConnectOpts { congestion: Some("reno".into()), ..Default::default() }).unwrap();
        assert_eq!(congestion(s.as_raw_fd()), "reno");
        let l = sock::listen(v4(), ListenOpts { congestion: Some("reno".into()), ..ListenOpts::default() }).unwrap();
        assert_eq!(congestion(l.as_raw_fd()), "reno");
    }

    #[test]
    fn a_congestion_control_that_the_system_lacks_is_an_error() {
        let e = socket_for(v4().into(), &ConnectOpts { congestion: Some("nosuch".into()), ..Default::default() }).unwrap_err();
        assert!(e.kind() == std::io::ErrorKind::Unsupported && e.to_string().starts_with("congestion_control"), "{e}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_user_timeout_is_read_back_on_linux() {
        let s = sock::tcp_for(&v4()).unwrap();
        sock::apply_stream(&s, &StreamOpts { user_timeout: Some(5000), ..Default::default() }).unwrap();
        assert_eq!(read(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT), 5000);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tfo_connect_is_read_back_on_linux() {
        let s = socket_for(v4().into(), &ConnectOpts { tfo: true, ..Default::default() }).unwrap();
        assert_eq!(read(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT), 1);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn tfo_connect_and_user_timeout_are_unsupported_elsewhere() {
        let e = socket_for(v4().into(), &ConnectOpts { tfo: true, ..Default::default() }).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
        let s = sock::tcp_for(&v4()).unwrap();
        let e = sock::apply_stream(&s, &StreamOpts { user_timeout: Some(5), ..Default::default() }).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bind_to_device_is_read_back_or_refused_without_privilege() {
        match sock::listen(v4(), ListenOpts { interface: Some("lo".into()), ..ListenOpts::default() }) {
            Ok(s) => {
                let mut buf = [0u8; 16];
                let mut len = buf.len() as libc::socklen_t;
                // SAFETY: `buf`/`len` are valid for writes of the advertised size.
                let r = unsafe {
                    libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BINDTODEVICE, buf.as_mut_ptr().cast(), &mut len)
                };
                assert_eq!(r, 0);
                assert_eq!(&buf[..len as usize - 1], b"lo");
            }
            Err(e) => assert!(matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)), "{e}"),
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn interface_is_unsupported_elsewhere() {
        let e = sock::listen(v4(), ListenOpts { interface: Some("lo0".into()), ..ListenOpts::default() }).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::Unsupported);
    }

    /// 192.0.2.0/24 and 2001:db8::/32 are for examples: no machine has them.
    #[test]
    fn an_address_that_is_not_here_can_be_listened_on_with_freebind_only() {
        for addr in ["192.0.2.1:0", "[2001:db8::1]:0"] {
            let addr: SocketAddr = addr.parse().unwrap();
            if addr.is_ipv6() && !sock::has_ipv6() {
                continue;
            }
            let open = |freebind| (sock::open(addr.into(), 2, &ListenOpts { freebind, ..ListenOpts::default() }), sock::udp_open(addr, 2, &ListenOpts { freebind, ..ListenOpts::default() }));
            let (tcp, udp) = open(false);
            assert_eq!(tcp.unwrap_err().kind(), std::io::ErrorKind::AddrNotAvailable);
            assert_eq!(udp.unwrap_err().kind(), std::io::ErrorKind::AddrNotAvailable);
            let (tcp, udp) = open(true);
            if cfg!(target_os = "linux") {
                assert_eq!((tcp.unwrap().len(), udp.unwrap().len()), (2, 2));
            } else {
                assert_eq!(tcp.unwrap_err().kind(), std::io::ErrorKind::Unsupported);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn transparent_is_read_back_or_refused_without_privilege() {
        match sock::listen(v4(), ListenOpts { transparent: true, ..ListenOpts::default() }) {
            Ok(s) => assert_eq!(read(s.as_raw_fd(), libc::IPPROTO_IP, libc::IP_TRANSPARENT), 1),
            Err(e) => assert!(matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)), "{e}"),
        }
    }
}
