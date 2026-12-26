//! Messages to another process of this machine that carry sockets: a worker gives those of its sessions
//! to the one that replaces it. Each message arrives whole with its sockets, or not at all.
//!
//! The master makes a [`pair`] for a worker, and starts it with an end ([`crate::inherit::spawn_with`]);
//! there, [`Ferry::adopt`] takes it. Both ends send and receive.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::ptr;

use crate::inbox;
use crate::notes::Notes;
use crate::sock::Sock;
use crate::sys::uninterrupted;

/// The longest message.
pub const LONGEST: usize = inbox::LONGEST;
/// Sockets that one message carries at most.
pub const MOST: usize = 32;
/// Bytes for the note about them. Those that arrive are in this process, whether there is room for their numbers
/// or not, and on macOS nobody could close the others. So this is as much as a message can bring anywhere: Linux
/// passes on 253 at once, and the BSD systems 2 KB of notes.
const NOTE: usize = 2048 + 64;

#[derive(Debug)]
pub struct Ferry(UnixDatagram);

pub fn pair() -> io::Result<(Ferry, Ferry)> {
    let (one, other) = inbox::both_ways()?;
    Ok((Ferry(one), Ferry(other)))
}

impl Ferry {
    /// Takes an end that was passed on to this process, if `fd` is one that nobody has taken yet.
    pub fn adopt(fd: RawFd) -> Option<Ferry> {
        inbox::adopt(fd).map(Ferry)
    }

    pub fn try_clone(&self) -> io::Result<Ferry> {
        self.0.try_clone().map(Ferry)
    }

    /// The same socket for the event loop, to wait for its turn.
    pub fn sock(&self) -> io::Result<Sock> {
        Ok(Sock::from(OwnedFd::from(self.0.try_clone()?)))
    }

    /// Sends a message with `socks`, which stay open here too. It does not wait: `WouldBlock`, or an error of
    /// [another kind](is_full) that means the same.
    pub fn send(&self, message: &[u8], socks: &[BorrowedFd<'_>]) -> io::Result<()> {
        if message.is_empty() || message.len() > LONGEST || socks.len() > MOST {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "a message that is too long"));
        }
        self.post(message, socks)
    }

    fn post(&self, message: &[u8], socks: &[BorrowedFd<'_>]) -> io::Result<()> {
        let mut part = libc::iovec { iov_base: message.as_ptr().cast_mut().cast(), iov_len: message.len() };
        let mut note = Notes::<NOTE>::EMPTY;
        // SAFETY: zero is valid for this structure of numbers and pointers.
        let mut head: libc::msghdr = unsafe { mem::zeroed() };
        (head.msg_iov, head.msg_iovlen) = (&mut part, 1);
        if !socks.is_empty() {
            let len = mem::size_of_val(socks) as libc::c_uint;
            const { assert!(mem::size_of::<BorrowedFd<'_>>() == mem::size_of::<RawFd>()) };
            head.msg_control = note.0.as_mut_ptr().cast();
            // SAFETY: the macros count, and give places within `note`, which has room for the numbers and what goes
            // before them (the assertion looks). The numbers need not be aligned there.
            unsafe {
                assert!(libc::CMSG_SPACE(len) as usize <= NOTE, "no room for the sockets");
                head.msg_controllen = libc::CMSG_SPACE(len) as _;
                let first = libc::CMSG_FIRSTHDR(&head);
                (*first).cmsg_level = libc::SOL_SOCKET;
                (*first).cmsg_type = libc::SCM_RIGHTS;
                (*first).cmsg_len = libc::CMSG_LEN(len) as _;
                for (i, sock) in socks.iter().enumerate() {
                    ptr::write_unaligned(libc::CMSG_DATA(first).cast::<RawFd>().add(i), sock.as_raw_fd());
                }
            }
        }
        // SAFETY: `head` points to a part and a note of the lengths it says, which live until the call is over.
        uninterrupted(|| unsafe { libc::sendmsg(self.0.as_raw_fd(), &head, libc::MSG_DONTWAIT) }).map(drop)
    }

    /// The next message, and its sockets. `WouldBlock`: there is none. `InvalidData`: there was one, and it is
    /// lost, for not all of it has arrived.
    pub fn recv(&self, room: &mut [u8]) -> io::Result<(usize, Vec<Sock>)> {
        self.take(room, NOTE)
    }

    /// `beside`: so many bytes may the note have.
    fn take(&self, room: &mut [u8], beside: usize) -> io::Result<(usize, Vec<Sock>)> {
        let mut part = libc::iovec { iov_base: room.as_mut_ptr().cast(), iov_len: room.len() };
        let mut note = Notes::<NOTE>::EMPTY;
        // SAFETY: zero is valid for this structure of numbers and pointers.
        let mut head: libc::msghdr = unsafe { mem::zeroed() };
        (head.msg_iov, head.msg_iovlen) = (&mut part, 1);
        (head.msg_control, head.msg_controllen) = (note.0.as_mut_ptr().cast(), beside.min(NOTE) as _);
        #[cfg(target_os = "macos")]
        let flags = libc::MSG_DONTWAIT;
        #[cfg(not(target_os = "macos"))]
        let flags = libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC;
        // SAFETY: `head` points to a part and a note of the lengths it says (at most), which are writable and live
        // until the end of this function.
        let len = uninterrupted(|| unsafe { libc::recvmsg(self.0.as_raw_fd(), &mut head, flags) })?;
        let mut socks = Vec::new();
        for note in note.of(&head).filter(|note| note.kind == (libc::SOL_SOCKET, libc::SCM_RIGHTS)) {
            for fd in note.data.as_chunks().0.iter().map(|fd| RawFd::from_ne_bytes(*fd)).filter(|fd| *fd >= 0) {
                // SAFETY: the system has just made this descriptor for this process, and tells its number once, here.
                socks.push(Sock::from(unsafe { OwnedFd::from_raw_fd(fd) }));
            }
        }
        #[cfg(target_os = "macos")]
        socks.iter().try_for_each(|s| crate::inherit::set_cloexec(s.as_raw_fd(), true))?;
        if head.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 || socks.len() > MOST {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "a message that is not whole"));
        }
        Ok((len, socks))
    }
}

impl AsRawFd for Ferry {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// Whether a message was not sent because too much waits already: it may be tried again soon.
pub fn is_full(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::ENOMEM | libc::ETOOMANYREFS))
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;
    use std::os::fd::AsFd;

    use super::*;
    use crate::sock;

    #[test]
    fn sockets_arrive_with_their_message_and_work_there() {
        let (here, there) = pair().unwrap();
        let mut room = [0; LONGEST];
        assert_eq!(there.recv(&mut room).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        let ours: Vec<UdpSocket> = (0..MOST).map(|_| UdpSocket::bind("127.0.0.1:0").unwrap()).collect();
        let names: Vec<_> = ours.iter().map(|s| s.local_addr().unwrap()).collect();
        here.send(b"all", &ours.iter().map(|s| s.as_fd()).collect::<Vec<_>>()).unwrap();
        here.send(b"none", &[]).unwrap();
        drop(ours);
        let (len, socks) = there.recv(&mut room).unwrap();
        assert_eq!(&room[..len], b"all");
        assert_eq!(socks.iter().map(|s| sock::local_addr(s).unwrap()).collect::<Vec<_>>(), names, "they are open still");
        let (len, socks) = there.recv(&mut room).unwrap();
        assert_eq!((&room[..len], socks.len()), (&b"none"[..], 0));
        // The other way as well.
        there.send(b"back", &[]).unwrap();
        assert_eq!(here.recv(&mut room).unwrap().0, 4);
    }

    /// Whether nobody has the other end of `from` any more.
    fn is_let_go(mut from: std::fs::File) -> bool {
        use std::io::Read;
        let (done, is_done) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(from.read(&mut [0; 1]).unwrap()));
        is_done.recv_timeout(std::time::Duration::from_secs(10)) == Ok(0)
    }

    #[test]
    fn a_message_with_too_many_sockets_is_refused_and_none_of_them_stays_open() {
        for many in [MOST + 1, 60, 100] {
            let (here, there) = pair().unwrap();
            let (read, write) = crate::inherit::ready_pipe().unwrap();
            here.post(b"many", &vec![write.as_fd(); many]).unwrap();
            here.send(b"next", &[]).unwrap();
            let mut room = [0; LONGEST];
            assert_eq!(there.recv(&mut room).unwrap_err().kind(), io::ErrorKind::InvalidData, "{many}");
            assert_eq!(there.recv(&mut room).unwrap().0, 4);
            drop(write);
            assert!(is_let_go(read), "{many}");
        }
    }

    #[test]
    fn without_room_for_the_note_the_message_is_refused_and_the_next_one_comes() {
        let (here, there) = pair().unwrap();
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        // SAFETY: it only computes a length.
        let before = unsafe { libc::CMSG_LEN(0) } as usize;
        // (With no room at all macOS does not even say that there was something.)
        for beside in [1, before - 1, before, before + 3, before + 4, before + 11] {
            here.send(b"three", &[s.as_fd(); 3]).unwrap();
            let e = there.take(&mut [0; 8], beside).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{beside}");
            here.send(b"four", &[s.as_fd(); 3]).unwrap();
            let (len, socks) = there.recv(&mut [0; 8]).unwrap();
            assert_eq!((len, socks.len()), (4, 3), "{beside}");
        }
        assert!(s.local_addr().is_ok());
    }

    #[test]
    fn what_does_not_fit_is_not_sent() {
        let (here, there) = pair().unwrap();
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(here.send(&[0; LONGEST + 1], &[]).is_err());
        assert!(here.send(b"x", &[s.as_fd(); MOST + 1]).is_err());
        assert!(there.recv(&mut [0; 8]).is_err());
        let full = (0..100_000).find_map(|_| here.send(&[7; LONGEST], &[]).err()).unwrap();
        assert!(is_full(&full), "{full}");
        // Somebody who is gone takes nothing, and that is another error.
        let (here, there) = pair().unwrap();
        drop(there);
        let since = std::time::Instant::now();
        // (A process that another test is just starting has a copy for a moment.)
        while !here.send(b"x", &[]).is_err_and(|e| !is_full(&e)) {
            assert!(since.elapsed() < std::time::Duration::from_secs(10));
        }
    }
}
