//! What a machine that shares an address with others (VRRP) wants of the system: raw sockets for the
//! protocol, the addresses of an interface, and packets that tell the machines around where an address
//! is. Linux only; elsewhere everything fails with [`io::ErrorKind::Unsupported`].

use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::time::Duration;

#[cfg(any(target_os = "linux", test))]
mod netlink;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{Addresses, Announcer, Receiver, Sender, interface};

#[cfg(not(target_os = "linux"))]
mod elsewhere;
#[cfg(not(target_os = "linux"))]
pub use elsewhere::{Addresses, Announcer, Receiver, Sender, interface};

/// An interface as it is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interface {
    /// Another one if it has been taken away and made anew.
    pub index: u32,
    /// It is switched on, and there is something at the other end of its cable.
    pub up: bool,
    /// The address of the card, if it is one of Ethernet.
    pub mac: Option<[u8; 6]>,
}

/// An address that an interface has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assigned {
    pub ip: IpAddr,
    pub prefix: u8,
    /// For how many seconds it will stay. `None`: until somebody takes it away.
    pub seconds: Option<u32>,
    /// It came after another one of the same network.
    pub secondary: bool,
    /// Nobody else has it, as far as the system knows. (It asks before it uses one of IPv6.)
    pub usable: bool,
}

/// A packet that has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packet {
    /// The first `len` bytes are a datagram with its header.
    V4 { len: usize },
    /// They are what a datagram has carried, and this was in its header.
    V6 { len: usize, from: Ipv6Addr, to: Ipv6Addr, hops: u8 },
}

/// The address from which this machine speaks: one that is its own. For IPv6 it is the one that every
/// interface has.
pub fn own_address(all: &[Assigned], v6: bool, shared: &[IpAddr]) -> Option<IpAddr> {
    let own = || all.iter().filter(|a| a.usable && !shared.contains(&a.ip));
    let found = match v6 {
        true => own().find(|a| matches!(a.ip, IpAddr::V6(ip) if ip.is_unicast_link_local())),
        false => own().filter(|a| a.ip.is_ipv4()).min_by_key(|a| a.secondary),
    };
    found.map(|a| a.ip)
}

/// Waits until one of `sockets` has something to read, or `time` is over. Says which of them have.
pub fn wait(sockets: &[BorrowedFd<'_>], time: Duration) -> io::Result<Vec<bool>> {
    let mut all: Vec<libc::pollfd> = sockets.iter().map(|s| libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLIN, revents: 0 }).collect();
    let ms = time.as_micros().div_ceil(1000).min(i32::MAX as u128) as libc::c_int;
    // SAFETY: `all` is a writable array of as many entries as is said; the sockets are open.
    let ready = unsafe { libc::poll(all.as_mut_ptr(), all.len() as libc::nfds_t, ms) };
    match crate::sys::cvt(ready) {
        Err(e) if e.kind() != io::ErrorKind::Interrupted => Err(e),
        // (After a signal nothing is known.)
        ready => Ok(all.iter().map(|p| ready.is_ok() && p.revents != 0).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    fn address(ip: &str, secondary: bool, usable: bool) -> Assigned {
        Assigned { ip: ip.parse().unwrap(), prefix: 24, seconds: None, secondary, usable }
    }

    #[test]
    fn a_machine_speaks_from_an_address_of_its_own() {
        let all = [
            address("10.0.0.100", false, true),
            address("10.0.0.7", true, true),
            address("10.0.0.1", false, true),
            address("2001:db8::1", false, true),
            address("fe80::64", false, true),
            address("fe80::9", false, false),
            address("fe80::1", false, true),
        ];
        let own = |v6, shared: &[&str]| own_address(&all, v6, &shared.iter().map(|ip| ip.parse().unwrap()).collect::<Vec<_>>()).map(|ip| ip.to_string());
        assert_eq!(own(false, &["10.0.0.100"]).as_deref(), Some("10.0.0.1"));
        assert_eq!(own(false, &["10.0.0.100", "10.0.0.1"]).as_deref(), Some("10.0.0.7"));
        assert_eq!(own(false, &["10.0.0.100", "10.0.0.1", "10.0.0.7"]), None);
        assert_eq!(own(true, &["fe80::64"]).as_deref(), Some("fe80::1"));
        assert_eq!(own(true, &["fe80::64", "fe80::1"]), None, "one that is being checked cannot be used");
    }

    #[test]
    fn it_waits_for_the_first_that_has_something_and_not_for_ever() {
        let (a, mut to_a) = UnixStream::pair().unwrap();
        let (b, _to_b) = UnixStream::pair().unwrap();
        let start = Instant::now();
        assert_eq!(wait(&[a.as_fd(), b.as_fd()], Duration::from_millis(20)).unwrap(), [false, false]);
        assert!(start.elapsed() >= Duration::from_millis(20));
        to_a.write_all(b"x").unwrap();
        assert_eq!(wait(&[a.as_fd(), b.as_fd()], Duration::from_secs(60)).unwrap(), [true, false]);
        assert!(start.elapsed() < Duration::from_secs(30));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn elsewhere_it_is_refused() {
        assert_eq!(interface("lo0").unwrap_err().kind(), io::ErrorKind::Unsupported);
    }
}
