//! The scheduling priority of the process (setpriority(2)): from -20, which goes first, to 19.

use std::io;

/// The priority of the calling process.
pub fn get() -> i32 {
    // SAFETY: getpriority takes no pointers. (-1 may be an answer or an error; for the calling process
    // it cannot fail.)
    unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) }
}

/// Sets it for all threads that the calling one starts from now on. Only root may ask for less than it
/// has.
pub fn set(priority: i32) -> io::Result<()> {
    // SAFETY: setpriority takes no pointers; 0 is the calling process.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, priority) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
