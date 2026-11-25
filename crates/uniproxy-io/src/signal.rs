//! Termination signals, delivered to one dedicated thread instead of interrupting
//! arbitrary event-loop threads.
//!
//! Call [`block_termination`] in the main thread before starting any other thread (they
//! inherit the mask), then [`wait_termination`] on a thread of your choice.

use std::io;

fn term_set() -> libc::sigset_t {
    // SAFETY: sigemptyset/sigaddset initialize and fill a plain sigset_t we own.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGHUP);
        set
    }
}

/// Blocks SIGTERM and SIGINT for the calling thread and every thread it starts later.
pub fn block_termination() -> io::Result<()> {
    let set = term_set();
    // SAFETY: valid set pointer; a null old-set pointer is allowed.
    let r = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
    if r != 0 { Err(io::Error::from_raw_os_error(r)) } else { Ok(()) }
}

/// Waits for SIGTERM or SIGINT (which must be blocked, see [`block_termination`]) and
/// returns its number.
pub fn wait_termination() -> io::Result<i32> {
    let set = term_set();
    let mut sig: libc::c_int = 0;
    // SAFETY: valid set and out pointer.
    let r = unsafe { libc::sigwait(&set, &mut sig) };
    if r != 0 { Err(io::Error::from_raw_os_error(r)) } else { Ok(sig) }
}
