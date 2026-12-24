//! Breaking off a TCP connection so that the peer hears of it as little as wanted.

use std::io;
use std::os::fd::{AsRawFd, RawFd};

use crate::sockopt::set_nolinger;
use crate::sys::{cvt, setsockopt_int};

/// What the peer notices of the end of a connection that is broken off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parting {
    /// The usual end of a connection.
    Close,
    /// A reset. Nothing of the connection is left here, not even for a while.
    Reset,
    /// Nothing, as far as the system allows it: for the peer the connection goes on, and it finds
    /// out alone. With `hops` a reset that gets no farther than so many hops, for the firewalls on
    /// the way.
    Vanish { hops: Option<u8> },
}

/// Ends the connection. The descriptor stays open, and everything done with it fails from now on; on
/// macOS a write right after it is sometimes still taken, and goes nowhere.
pub(crate) fn part(fd: RawFd, how: Parting) {
    if how == Parting::Close {
        return shut(fd);
    }
    // From here on every end is a reset, and what has not been sent is forgotten.
    let _ = set_nolinger(fd);
    if let Parting::Vanish { hops } = how {
        settle(fd);
        if hops.is_some() || !silence(fd) {
            limit_hops(fd, hops.unwrap_or(1));
        }
    }
    if disconnect(fd).is_err() {
        shut(fd);
    }
}

fn shut(fd: RawFd) {
    // It fails only if the peer has gone already.
    let _ = crate::sock::shutdown_fd(fd, libc::SHUT_RDWR);
}

/// Confirms what has come: the peer would send it again, and that would be answered with a reset.
fn settle(_fd: RawFd) {
    #[cfg(target_os = "linux")]
    {
        /// More is not worth the time.
        const MOST: usize = 256 * 1024;
        // SAFETY: with MSG_TRUNC, TCP throws the bytes away and never looks at the address. A socket
        // of another kind that would write there gets an error from the kernel: nothing is at zero.
        while unsafe { libc::recv(_fd, std::ptr::null_mut(), MOST, libc::MSG_TRUNC | libc::MSG_DONTWAIT) } == MOST as isize {}
        let _ = setsockopt_int(_fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK, 1);
    }
}

/// Makes the end of the connection silent. False if that is not possible, as a rule because the
/// process has no `CAP_NET_ADMIN`.
fn silence(_fd: RawFd) -> bool {
    #[cfg(target_os = "linux")]
    return setsockopt_int(_fd, libc::IPPROTO_TCP, libc::TCP_REPAIR, 1).is_ok();
    #[cfg(not(target_os = "linux"))]
    false
}

/// The packets sent from now on get no farther. One of the two options fits the socket, or both, if
/// it is one of IPv6 with a peer of IPv4.
fn limit_hops(fd: RawFd, hops: u8) {
    let _ = setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TTL, hops.into());
    let _ = setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, hops.into());
}

/// Forgets the connection: a reset is sent, unless it is silenced. Not on the BSDs, where the end
/// of the connection has to do.
#[cfg(target_vendor = "apple")]
fn disconnect(fd: RawFd) -> io::Result<()> {
    // SAFETY: the call takes nothing but numbers.
    cvt(unsafe { libc::disconnectx(fd, libc::SAE_ASSOCID_ANY, libc::SAE_CONNID_ANY) }).map(drop)
}

/// Forgets the connection: a reset is sent, unless it is silenced. Not on the BSDs, where the end
/// of the connection has to do.
#[cfg(not(target_vendor = "apple"))]
fn disconnect(fd: RawFd) -> io::Result<()> {
    if cfg!(not(target_os = "linux")) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // SAFETY: zero is valid for the structure, which consists of integers.
    let mut nowhere: libc::sockaddr = unsafe { std::mem::zeroed() };
    nowhere.sa_family = libc::AF_UNSPEC as libc::sa_family_t;
    // SAFETY: `nowhere` is a sockaddr of the length that is passed.
    cvt(unsafe { libc::connect(fd, &nowhere, std::mem::size_of_val(&nowhere) as libc::socklen_t) }).map(drop)
}

/// Marks the packets of the connection for the firewall and for routing (Linux `SO_MARK`, which
/// needs `CAP_NET_ADMIN`; FreeBSD `SO_USER_COOKIE`).
pub(crate) fn set_mark(fd: RawFd, mark: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_MARK, mark as libc::c_int);
    #[cfg(target_os = "freebsd")]
    return setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_USER_COOKIE, mark as libc::c_int);
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        let _ = (fd, mark);
        Err(crate::sockopt::unsupported("mark"))
    }
}

/// Whether this process may mark packets.
pub fn may_mark() -> io::Result<()> {
    set_mark(std::net::UdpSocket::bind("127.0.0.1:0")?.as_raw_fd(), 0)
}

/// The type of service (or DSCP, in the upper six bits) of the packets of the connection.
pub(crate) fn set_tos(fd: RawFd, tos: u8) -> io::Result<()> {
    let v4 = setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TOS, tos.into());
    let v6 = setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, tos.into());
    v4.or(v6)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    /// The client and the server of a connection, with a word on its way that nobody has read.
    fn connected(addr: &str) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(addr).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        client.write_all(b"hello").unwrap();
        (client, listener.accept().unwrap().0)
    }

    #[test]
    fn nothing_can_be_done_with_a_connection_that_was_broken_off() {
        for how in [Parting::Close, Parting::Reset, Parting::Vanish { hops: None }, Parting::Vanish { hops: Some(3) }] {
            let (_client, mut server) = connected("127.0.0.1:0");
            server.set_nonblocking(true).unwrap();
            part(server.as_raw_fd(), how);
            let mut tries = if cfg!(target_vendor = "apple") { 1000 } else { 1 };
            while server.write(b"more").is_ok() {
                tries -= 1;
                assert!(tries > 0, "{how:?}");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    #[test]
    fn a_reset_is_what_the_client_hears() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let (mut client, server) = connected(addr);
            part(server.as_raw_fd(), Parting::Reset);
            drop(server);
            assert_eq!(client.read(&mut [0; 8]).unwrap_err().kind(), ErrorKind::ConnectionReset, "{addr}");
        }
    }

    #[test]
    fn a_connection_that_vanishes_gets_the_hops_or_is_silenced() {
        for (hops, expected) in [(None, 1), (Some(3), 3)] {
            let (_client, server) = connected("127.0.0.1:0");
            let fd = server.as_raw_fd();
            part(fd, Parting::Vanish { hops });
            let ttl = crate::sys::getsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TTL).unwrap();
            let is_silenced = hops.is_none() && silence(fd);
            assert!(ttl == expected || is_silenced, "{hops:?}: {ttl}");
        }
    }

    #[test]
    fn a_mark_is_set_or_the_process_may_not() {
        let (_client, server) = connected("127.0.0.1:0");
        let set = set_mark(server.as_raw_fd(), 0x4d2);
        assert_eq!(set.is_ok(), may_mark().is_ok());
        #[cfg(target_os = "linux")]
        match set {
            Ok(()) => assert_eq!(crate::sys::getsockopt_int(server.as_raw_fd(), libc::SOL_SOCKET, libc::SO_MARK).unwrap(), 0x4d2),
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EPERM)),
        }
    }

    #[test]
    fn the_type_of_service_is_set_for_both_families() {
        for (addr, level, name) in [("127.0.0.1:0", libc::IPPROTO_IP, libc::IP_TOS), ("[::1]:0", libc::IPPROTO_IPV6, libc::IPV6_TCLASS)] {
            let (client, _server) = connected(addr);
            set_tos(client.as_raw_fd(), 0x20).unwrap();
            assert_eq!(crate::sys::getsockopt_int(client.as_raw_fd(), level, name).unwrap(), 0x20, "{addr}");
        }
    }
}
