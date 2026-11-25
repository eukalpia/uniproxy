//! Completion-model I/O for UniProxy.
//!
//! [`Driver`] accepts operations (accept / recv / send / connect) tagged with a [`Token`]
//! and hands back [`Completion`]s with the result and the caller's buffer. Backends:
//! kqueue on macOS / FreeBSD, epoll on Linux (both emulate completions over readiness).
//! io_uring and IOCP plug into the same API later.
//!
//! This is the only crate in the workspace allowed to use `unsafe`; every block carries
//! a `SAFETY:` comment.

#![cfg(unix)]

mod sys;
pub mod inherit;
pub mod privs;
pub mod signal;
pub mod sock;
mod driver;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod kqueue;
#[cfg(target_os = "linux")]
mod epoll;

pub use driver::{Completion, Driver, Notifier, Op, Token};
pub use sock::Sock;

/// Effective user id of the process (0 = root).
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Offset of local time from UTC at Unix time `secs`, in seconds (east positive), from the
/// system time zone (TZ / /etc/localtime). 0 if it cannot be determined.
pub fn utc_offset_secs(secs: i64) -> i32 {
    let t: libc::time_t = secs as libc::time_t;
    // SAFETY: an all-zero tm is a valid out-parameter; localtime_r is the thread-safe variant
    // and only writes into it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointers to a time_t and a tm we own.
    let r = unsafe { libc::localtime_r(&t, &mut tm) };
    if r.is_null() { 0 } else { tm.tm_gmtoff as i32 }
}
