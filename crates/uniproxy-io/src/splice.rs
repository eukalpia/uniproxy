//! Bytes that go from one socket to another without being copied: through a pipe of the system, which
//! holds the very pages that they came in (`splice` of Linux).

use std::io;
use std::os::fd::BorrowedFd;

/// So much goes into a pipe at once, at most.
pub const PIPE_MOST: usize = 256 * 1024;

#[cfg(target_os = "linux")]
mod system {
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

    use crate::sys::{cvt, uninterrupted};

    #[derive(Debug)]
    pub struct Ends {
        read: OwnedFd,
        write: OwnedFd,
    }

    impl Ends {
        pub fn new() -> io::Result<Ends> {
            let mut fds = [0; 2];
            // SAFETY: `fds` has room for the two descriptors that pipe2 writes.
            cvt(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) })?;
            // SAFETY: pipe2 has just opened both, and nobody else knows them.
            let ends = unsafe { Ends { read: OwnedFd::from_raw_fd(fds[0]), write: OwnedFd::from_raw_fd(fds[1]) } };
            // Packets that come one by one take a place each, and an ordinary pipe has only sixteen. The
            // system may refuse more to a user with many pipes: this one works all the same.
            // SAFETY: a plain call on a descriptor that is ours.
            let _ = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, super::PIPE_MOST as libc::c_int) };
            Ok(ends)
        }

        pub fn fill(&self, from: BorrowedFd<'_>, most: usize) -> io::Result<usize> {
            splice(from, self.write.as_fd(), most)
        }

        pub fn drain(&self, to: BorrowedFd<'_>, most: usize) -> io::Result<usize> {
            splice(self.read.as_fd(), to, most)
        }
    }

    fn splice(from: BorrowedFd<'_>, to: BorrowedFd<'_>, most: usize) -> io::Result<usize> {
        let (from, to) = (from.as_raw_fd(), to.as_raw_fd());
        let none = std::ptr::null_mut();
        // SAFETY: both descriptors are open during the call; no offsets are given, so nothing is written to
        // the memory of the process.
        uninterrupted(|| unsafe { libc::splice(from, none, to, none, most, libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK) })
    }
}

#[cfg(not(target_os = "linux"))]
mod system {
    use std::io;
    use std::os::fd::BorrowedFd;

    /// There is none.
    #[derive(Debug)]
    pub enum Ends {}

    impl Ends {
        pub fn new() -> io::Result<Ends> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub fn fill(&self, _: BorrowedFd<'_>, _: usize) -> io::Result<usize> {
            match *self {}
        }

        pub fn drain(&self, _: BorrowedFd<'_>, _: usize) -> io::Result<usize> {
            match *self {}
        }
    }
}

/// A pipe, and how much is in it.
#[derive(Debug)]
pub struct Pipe {
    ends: system::Ends,
    holds: usize,
}

impl Pipe {
    /// Fails where the system has no `splice`, and when too many files are open.
    pub fn new() -> io::Result<Pipe> {
        Ok(Pipe { ends: system::Ends::new()?, holds: 0 })
    }

    pub fn holds(&self) -> usize {
        self.holds
    }

    /// Takes up to `most` bytes of what has come on `from`. `Ok(0)`: nothing more will. The pipe has to be
    /// empty: the system does not tell a full pipe from a silent socket.
    pub fn fill(&mut self, from: BorrowedFd<'_>, most: usize) -> io::Result<usize> {
        if self.holds > 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.holds = self.ends.fill(from, most.min(PIPE_MOST))?;
        Ok(self.holds)
    }

    /// Sends what it holds, or a part of that.
    pub fn drain(&mut self, to: BorrowedFd<'_>) -> io::Result<usize> {
        let n = self.ends.drain(to, self.holds)?;
        self.holds -= n;
        Ok(n)
    }
}
