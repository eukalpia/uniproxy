//! HTTP/2 limits: `limits.http2` for the clients, `limits.http2_upstream` for the servers.

/// `limits.http2`: how the proxy serves HTTP/2 to its clients (HAProxy `tune.h2.fe.*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2 {
    /// `false`: no HTTP/2 at all, not even `h2` in ALPN (HAProxy `tune.h2.fe.enabled off`).
    pub enabled: bool,
    /// Streams open at once on a connection (SETTINGS_MAX_CONCURRENT_STREAMS). 1 to 10 000.
    pub max_streams: u32,
    /// Per-stream receive window in bytes (SETTINGS_INITIAL_WINDOW_SIZE). 65 535 to 1 MiB.
    pub initial_window: u32,
    /// Largest frame we accept (SETTINGS_MAX_FRAME_SIZE). 16 KiB to 1 MiB.
    pub max_frame_size: u32,
    /// HPACK dynamic table, bytes (SETTINGS_HEADER_TABLE_SIZE). 0 to 64 KiB.
    pub header_table_size: u32,
    /// Streams one connection may serve before a graceful GOAWAY. `None`: no limit.
    pub max_total_streams: Option<u32>,
    /// RST_STREAM frames from one client per second before the connection is closed (rapid
    /// reset). 1 to 1000; the default is 100.
    pub max_resets_per_second: u32,
    /// Protocol violations of one connection before it is closed. 1 to 100 000.
    pub glitches_threshold: u32,
    /// Receive window of the whole connection in bytes: what one client may make the proxy hold.
    /// 64 KiB to 4 MiB.
    pub connection_window: u32,
    /// WebSocket over HTTP/2 (RFC 8441). `false`: browsers open an HTTP/1.1 connection for it
    /// (HAProxy `h2-workaround-bogus-websocket-clients`).
    pub websocket: bool,
    /// Which errors of clients go to the access log (`tune.h2.log-errors`).
    pub log_errors: H2Errors,
}

/// The errors of HTTP/2 clients that the log tells of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum H2Errors {
    None,
    /// Those that end the connection.
    Connection,
    /// These, and requests that are refused on their stream.
    #[default]
    Stream,
}

impl Default for Http2 {
    fn default() -> Self {
        Http2 {
            enabled: true,
            max_streams: 100,
            initial_window: 65_535,
            max_frame_size: 16_384,
            header_table_size: 4096,
            max_total_streams: None,
            max_resets_per_second: 100,
            glitches_threshold: 100,
            connection_window: 1024 * 1024,
            websocket: true,
            log_errors: H2Errors::Stream,
        }
    }
}

/// `limits.http2_upstream`: how the proxy speaks HTTP/2 to servers (HAProxy `tune.h2.be.*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Upstream {
    /// Streams the proxy opens at once to one server connection. 1 to 10 000.
    pub max_streams: u32,
    /// Per-stream receive window in bytes. 65 535 to 1 MiB.
    pub initial_window: u32,
    /// Receive window of the whole server connection in bytes. 64 KiB to 16 MiB.
    pub connection_window: u32,
    /// Protocol violations of a server connection before it is closed. 1 to 100 000.
    pub glitches_threshold: u32,
    /// SETTINGS_MAX_FRAME_SIZE announced to the servers: the largest frame we take from them.
    /// 16 KiB to 16 MiB - 1. HAProxy's `tune.h2.max-frame-size` sets it on both sides.
    pub max_frame_size: u32,
}

impl Default for Http2Upstream {
    fn default() -> Self {
        Http2Upstream {
            max_streams: 100,
            initial_window: 128 * 1024,
            connection_window: 100 * 128 * 1024,
            glitches_threshold: 1000,
            max_frame_size: 16_384,
        }
    }
}
