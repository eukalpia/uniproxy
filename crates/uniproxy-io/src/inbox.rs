//! Messages to another process of this machine. Each arrives whole, or not at all.
//!
//! The master makes a [`pair`] for a worker, and starts it with an end ([`crate::inherit::spawn_with`]);
//! there, `adopt` takes it.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::UnixDatagram;

use crate::inherit::claim;
use crate::sock::{Sock, is_datagram};
use crate::sys::setsockopt_int;

/// The longest message. (More would not fit where the system has small buffers.)
pub const LONGEST: usize = 2048;

/// Bytes of messages that may wait. A system that does not give so much gives what it can.
const ROOM: libc::c_int = 1 << 20;

/// Where messages are sent.
#[derive(Debug)]
pub struct Outbox(UnixDatagram);

/// Where they are read.
#[derive(Debug)]
pub struct Inbox(UnixDatagram);

/// What has become of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    Taken,
    /// Too many wait already: it is lost.
    Full,
    /// Nobody reads any more.
    Gone,
}

pub fn pair() -> io::Result<(Outbox, Inbox)> {
    let (to, from) = both_ways()?;
    Ok((Outbox(to), Inbox(from)))
}

/// The two ends of it, each of which could do both.
pub(crate) fn both_ways() -> io::Result<(UnixDatagram, UnixDatagram)> {
    let (to, from) = UnixDatagram::pair()?;
    for end in [&to, &from] {
        end.set_nonblocking(true)?;
        for buffer in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
            let _ = setsockopt_int(end.as_raw_fd(), libc::SOL_SOCKET, buffer, ROOM);
        }
    }
    Ok((to, from))
}

impl Outbox {
    pub fn send(&self, message: &[u8]) -> Sent {
        loop {
            match self.0.send(message) {
                Ok(_) => return Sent::Taken,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Sent::Full,
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::ENOMEM | libc::EMSGSIZE)) => return Sent::Full,
                Err(_) => return Sent::Gone,
            }
        }
    }

    pub fn try_clone(&self) -> io::Result<Outbox> {
        self.0.try_clone().map(Outbox)
    }

    /// Takes an end that was passed on to this process, if `fd` is one that nobody has taken yet.
    pub fn adopt(fd: RawFd) -> Option<Outbox> {
        adopt(fd).map(Outbox)
    }
}

impl Inbox {
    /// Reads the next message into `room`. `WouldBlock`: there is none.
    pub fn recv(&self, room: &mut [u8]) -> io::Result<usize> {
        self.0.recv(room)
    }

    /// The same socket for the event loop, to wait for the next message.
    pub fn sock(&self) -> io::Result<Sock> {
        let own = OwnedFd::from(self.0.try_clone()?);
        Ok(Sock::from(own))
    }

    /// As [`Outbox::adopt`].
    pub fn adopt(fd: RawFd) -> Option<Inbox> {
        adopt(fd).map(Inbox)
    }
}

impl AsRawFd for Outbox {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl AsRawFd for Inbox {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// A nameless unix socket for datagrams that this process was started with.
pub(crate) fn adopt(fd: RawFd) -> Option<UnixDatagram> {
    let is_nameless = |s: BorrowedFd<'_>| s.try_clone_to_owned().and_then(|s| UnixDatagram::from(s).local_addr()).is_ok_and(|a| a.is_unnamed());
    claim(fd, |s| is_datagram(&s) && is_nameless(s)).map(UnixDatagram::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inherit::as_if_inherited;
    use std::os::fd::IntoRawFd;

    #[test]
    fn messages_arrive_whole_until_nobody_reads() {
        let (to, from) = pair().unwrap();
        let mut room = [0; LONGEST];
        assert_eq!(from.recv(&mut room).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        let long = vec![7; LONGEST];
        assert_eq!((to.send(&long), to.try_clone().unwrap().send(b"two")), (Sent::Taken, Sent::Taken));
        assert_eq!(from.recv(&mut room).unwrap(), LONGEST);
        assert_eq!(room[..], long[..]);
        assert_eq!(from.recv(&mut room).unwrap(), 3);
        let taken = (0..100_000).take_while(|_| to.send(&long) == Sent::Taken).count();
        assert!((1..100_000).contains(&taken) && to.send(&long) == Sent::Full, "{taken}");
        drop(from);
        // (A process that another test is just starting has a copy for a moment.)
        let since = std::time::Instant::now();
        while to.send(b"x") != Sent::Gone {
            assert!(since.elapsed() < std::time::Duration::from_secs(10), "nobody reads it");
        }
        assert_eq!(to.send(b"x"), Sent::Gone);
    }

    #[test]
    fn only_such_an_end_is_adopted() {
        let (to, from) = pair().unwrap();
        let fd = to.0.into_raw_fd();
        as_if_inherited(fd).unwrap();
        assert_eq!(Outbox::adopt(fd).unwrap().send(b"hello"), Sent::Taken);
        assert_eq!(from.recv(&mut [0; 9]).unwrap(), 5);

        let file = std::fs::File::open("/dev/null").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (stream, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        for fd in [-1, 0, 1, 2, 99_999, file.as_raw_fd(), udp.as_raw_fd(), stream.as_raw_fd()] {
            let _ = as_if_inherited(fd);
            assert!(Inbox::adopt(fd).is_none(), "{fd}");
        }
        assert!(udp.local_addr().is_ok() && stream.peer_addr().is_ok(), "they are left as they are");
    }

    #[test]
    fn an_end_has_one_owner() {
        let (to, _from) = pair().unwrap();
        let fd = to.0.into_raw_fd();
        as_if_inherited(fd).unwrap();
        let first = Outbox::adopt(fd).unwrap();
        assert!(Outbox::adopt(fd).is_none() && Inbox::adopt(fd).is_none());
        drop(first);
        // One that this process has made itself is nobody's to take.
        let (ours, _other) = pair().unwrap();
        assert!(Outbox::adopt(ours.as_raw_fd()).is_none());
    }
}
