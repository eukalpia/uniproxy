//! Thread-per-core async runtime for UniProxy.
//!
//! Each thread runs its own executor and I/O driver ([`block_on`]); tasks, sockets and
//! buffers never leave their thread. [`Runtime`] starts N such threads and offers a
//! listener they share. Cross-thread communication goes through [`channel`].

#![forbid(unsafe_code)]

mod channel;
mod exec;
mod net;
mod runtime;
mod time;

pub use channel::{Receiver, Sender, channel};
pub use exec::{
    JoinHandle, begin_shutdown, block_on, buf_pool, now, panicked_tasks, shutdown_requested, small_buf_pool, spawn,
    wait_shutdown,
};
pub use net::{AsyncStream, TcpListener, TcpStream};
pub use runtime::{LocalAccept, Runtime, SharedListener, ThreadCtx};
pub use time::{Elapsed, Sleep, sleep, sleep_until, timeout};
