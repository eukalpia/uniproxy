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
