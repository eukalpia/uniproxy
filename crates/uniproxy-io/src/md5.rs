//! Signatures on the packets of a TCP connection (RFC 2385): whoever does not know the password can
//! neither open one nor disturb it. Linux only.

use std::fmt;
use std::io;
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::RawFd;

/// The password for the signatures.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Md5Key(Box<[u8]>);

impl Md5Key {
    /// The longest that the system takes.
    pub const MOST: usize = 80;

    /// `None`: it is empty or too long.
    pub fn new(password: &str) -> Option<Md5Key> {
        (1..=Md5Key::MOST).contains(&password.len()).then(|| Md5Key(password.as_bytes().into()))
    }
}

impl fmt::Debug for Md5Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Md5Key(<redacted>)")
    }
}

/// Packets to and from `peer` are signed: before the socket connects to it.
pub(crate) fn sign_for(fd: RawFd, key: &Md5Key, peer: IpAddr) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return linux::set(fd, key, SocketAddr::new(peer, 0), None);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, key, peer);
        Err(crate::sockopt::unsupported("tcp_md5"))
    }
}

/// The same for whoever connects to this listener, which is one of IPv6 if `v6`, and takes clients
/// of IPv4 as well if `both`.
pub(crate) fn sign_for_all(fd: RawFd, key: &Md5Key, v6: bool, both: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let v4 = IpAddr::from(Ipv4Addr::UNSPECIFIED);
        if !v6 {
            return linux::set(fd, key, SocketAddr::new(v4, 0), Some(0));
        }
        if both {
            let mapped = Ipv4Addr::UNSPECIFIED.to_ipv6_mapped();
            linux::set(fd, key, SocketAddr::new(mapped.into(), 0), Some(0))?;
        }
        linux::set(fd, key, SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0), Some(0))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, key, v6, both);
        Err(crate::sockopt::unsupported("tcp_md5"))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    /// `struct tcp_md5sig` of the kernel.
    #[repr(C)]
    struct Signature {
        addr: libc::sockaddr_storage,
        flags: u8,
        prefix: u8,
        key_len: u16,
        ifindex: libc::c_int,
        key: [u8; Md5Key::MOST],
    }

    /// `prefix`: for the whole network of `peer`, which takes Linux 4.13.
    pub(super) fn set(fd: RawFd, key: &Md5Key, peer: SocketAddr, prefix: Option<u8>) -> io::Result<()> {
        const FLAG_PREFIX: u8 = 1;
        let mut bytes = [0; Md5Key::MOST];
        bytes[..key.0.len()].copy_from_slice(&key.0);
        let signature = Signature {
            addr: crate::sys::inet_from(&peer).0,
            flags: if prefix.is_some() { FLAG_PREFIX } else { 0 },
            prefix: prefix.unwrap_or(0),
            key_len: key.0.len() as u16,
            ifindex: 0,
            key: bytes,
        };
        let option = if prefix.is_some() { libc::TCP_MD5SIG_EXT } else { libc::TCP_MD5SIG };
        crate::sys::setsockopt_val(fd, libc::IPPROTO_TCP, option, &signature).map_err(|e| match e.raw_os_error() {
            Some(libc::ENOPROTOOPT) => io::Error::new(io::ErrorKind::Unsupported, "tcp_md5: this kernel has no signatures for TCP"),
            _ => e,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_has_a_length_and_is_not_shown() {
        assert!(Md5Key::new("").is_none() && Md5Key::new(&"x".repeat(81)).is_none());
        let key = Md5Key::new(&"x".repeat(80)).unwrap();
        assert_eq!(format!("{key:?}"), "Md5Key(<redacted>)");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_who_knows_the_password_gets_a_connection() {
        use crate::connect::{ConnectOpts, socket_for};
        use crate::sock::{self, ListenOpts};
        use std::os::fd::AsRawFd;
        use std::time::Duration;

        let key = |password| Md5Key::new(password).unwrap();
        for (at, to) in [("127.0.0.1", "127.0.0.1"), ("[::1]", "[::1]"), ("[::]", "[::1]"), ("[::]", "127.0.0.1")] {
            let opts = ListenOpts { md5: Some(key("secret")), v6only: Some(false), ..ListenOpts::default() };
            let listener = match sock::listen(format!("{at}:0").parse().unwrap(), opts) {
                Ok(l) => l,
                Err(e) => return assert_eq!(e.kind(), io::ErrorKind::Unsupported, "{e}"),
            };
            let to: SocketAddr = format!("{to}:{}", sock::local_addr(&listener).unwrap().port()).parse().unwrap();
            let is_answered = |md5: Option<Md5Key>, wait: Duration| {
                let s = socket_for(to.into(), &ConnectOpts { md5, ..ConnectOpts::default() }).unwrap();
                let (storage, len) = crate::sys::inet_from(&to);
                // SAFETY: `storage` holds a valid sockaddr of `len` bytes.
                let r = unsafe { libc::connect(s.as_raw_fd(), &storage as *const _ as *const libc::sockaddr, len) };
                assert!(r == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EINPROGRESS));
                let mut poll = libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                // SAFETY: `poll` is one valid entry.
                unsafe { libc::poll(&mut poll, 1, wait.as_millis() as i32) == 1 && poll.revents == libc::POLLOUT }
            };
            assert!(is_answered(Some(key("secret")), Duration::from_secs(5)), "{at} {to}");
            // (Nobody answers: the packets are dropped.)
            assert!(!is_answered(Some(key("Secret")), Duration::from_millis(200)), "{at} {to}");
            assert!(!is_answered(None, Duration::from_millis(200)), "{at} {to}");
        }
    }
}
