//! `limits.sockets`: the buffers and the write threshold of the TCP sockets of the process.

/// The socket settings of one side: `client` is the connections we accept, `server` the ones we
/// make to servers. Unset values keep the system's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sockets {
    pub client: SocketSide,
    pub server: SocketSide,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketSide {
    /// `SO_RCVBUF` in bytes. 4 KiB to 16 MiB.
    pub rcvbuf: Option<u32>,
    /// `SO_SNDBUF` in bytes. 4 KiB to 16 MiB.
    pub sndbuf: Option<u32>,
    /// `TCP_NOTSENT_LOWAT` in bytes: unsent data above which the socket stops being writable.
    /// Linux only. 1 byte to 16 MiB.
    pub notsent_lowat: Option<u32>,
}
