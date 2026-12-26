//! Thread-per-core async runtime for UniProxy.
//!
//! Each thread runs its own executor and I/O driver ([`block_on`]); tasks, sockets and
//! buffers never leave their thread. [`Runtime`] starts N such threads and offers a
//! listener they share. Cross-thread communication goes through [`channel`].

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod again;
mod aside;
mod balance;
mod boxed;
mod channel;
mod close;
mod cost;
mod desk;
mod exec;
pub mod figures;
mod net;
pub mod note;
mod ops;
pub mod overload;
mod pipes;
mod runtime;
mod time;

pub use again::keep_running;
pub use boxed::boxed;
pub use aside::{aside, in_background};
pub use balance::{Spread, served_here, spread};
pub use uniproxy_io::file;
pub use channel::{Receiver, Sender, channel};
pub use close::{CloseHandle, Closing};
pub use cost::{TaskCost, measure_tasks, restart_task_cost, task_cost};
pub use desk::{Bounds, Desk};
pub use exec::{
    JoinHandle, LARGE_BUF_SIZE, begin_shutdown, block_on, buf_pool, flow, large_buf, now, panicked_tasks, shutdown_began, shutdown_requested, small_buf_pool, spawn, try_now,
    until_shutdown, wait_shutdown,
};
pub use net::{AsyncStream, Handle, Leaving, OwnCalls, TcpListener, TcpStream, UdpListener, UdpSocket};
pub use uniproxy_io::{Md5Key, Parting, may_mark};
pub use uniproxy_io::path::PathState;
pub use uniproxy_io::connect::{ConnectOpts, Source, failed_here};
pub use uniproxy_io::sock::{KeepAlive, ListenOpts, StreamOpts};
pub use pipes::{Lent, give_up_pipes, lacks_pipes, limit_pipes, most_pipes, pipe};
pub use uniproxy_io::flow::{Flow, Over, Stage};
pub use uniproxy_io::splice::{PIPE_MOST, Pipe};
pub use runtime::{AcceptLoop, LocalAccept, Runtime, SharedListener, ThreadCtx, accept_loops, beside};
pub use time::{Elapsed, Sleep, Timer, sleep, sleep_until, timeout, after_events, yield_now};
