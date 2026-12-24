//! Reading what is in memory already, and sending a file from inside the kernel.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

/// Reads from `at` on, but only what the kernel has in memory: `WouldBlock` if that is not even the
/// first byte, or if the file system cannot tell. 0 at the end of the file.
#[cfg(target_os = "linux")]
pub(super) fn read_in_memory(file: BorrowedFd<'_>, room: &mut [u8], at: u64) -> io::Result<usize> {
    let part = libc::iovec { iov_base: room.as_mut_ptr().cast(), iov_len: room.len() };
    let at = offset(at)?;
    // SAFETY: `part` names `room`, which is writable for its length and outlives the call.
    let read = crate::sys::uninterrupted(|| unsafe { libc::preadv2(file.as_raw_fd(), &raw const part, 1, at, libc::RWF_NOWAIT) });
    read.map_err(|e| match e.raw_os_error() {
        Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL) => io::ErrorKind::WouldBlock.into(),
        _ => e,
    })
}

#[cfg(not(target_os = "linux"))]
pub(super) fn read_in_memory(_: BorrowedFd<'_>, _: &mut [u8], _: u64) -> io::Result<usize> {
    Err(io::ErrorKind::WouldBlock.into())
}

fn offset(at: u64) -> io::Result<libc::off_t> {
    libc::off_t::try_from(at).map_err(|_| io::ErrorKind::InvalidInput.into())
}

#[cfg(target_os = "linux")]
pub(super) fn send_file(file: BorrowedFd<'_>, to: BorrowedFd<'_>, at: u64, most: usize) -> io::Result<usize> {
    let mut at = offset(at)?;
    // SAFETY: both descriptors are open, and `at` is writable for the length of the call.
    crate::sys::uninterrupted(|| unsafe { libc::sendfile(to.as_raw_fd(), file.as_raw_fd(), &raw mut at, most) }).map_err(unsupported)
}

/// BSD tells how much it sent apart from whether something went wrong.
#[cfg(not(target_os = "linux"))]
pub(super) fn send_file(file: BorrowedFd<'_>, to: BorrowedFd<'_>, at: u64, most: usize) -> io::Result<usize> {
    crate::sys::uninterrupted_io(|| send_once(file, to, at, most))
}

#[cfg(not(target_os = "linux"))]
fn send_once(file: BorrowedFd<'_>, to: BorrowedFd<'_>, at: u64, most: usize) -> io::Result<usize> {
    let at = offset(at)?;
    let mut sent = libc::off_t::try_from(most).unwrap_or(libc::off_t::MAX);
    // SAFETY: both descriptors are open, `sent` is writable, and no headers are given.
    #[cfg(target_os = "macos")]
    let r = unsafe { libc::sendfile(file.as_raw_fd(), to.as_raw_fd(), at, &raw mut sent, std::ptr::null_mut(), 0) };
    #[cfg(target_os = "freebsd")]
    let r = {
        let most = std::mem::replace(&mut sent, 0) as usize;
        // SAFETY: as above.
        unsafe { libc::sendfile(file.as_raw_fd(), to.as_raw_fd(), at, most, std::ptr::null_mut(), &raw mut sent, 0) }
    };
    match crate::sys::cvt(r) {
        Ok(_) => Ok(sent as usize),
        Err(e) if sent > 0 && matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => Ok(sent as usize),
        Err(e) => Err(unsupported(e)),
    }
}

fn unsupported(e: io::Error) -> io::Error {
    match e.raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => io::ErrorKind::Unsupported.into(),
        _ => e,
    }
}
