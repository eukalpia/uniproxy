//! Settings we advertise, and the deterministic abuse limits.

/// Settings advertised to the peer and the local resource bounds.
///
/// Values outside the protocol range are clamped (documented per field), so construction never
/// fails. The defaults are for a server; see [`Settings::client`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// SETTINGS_MAX_CONCURRENT_STREAMS. A request beyond it gets REFUSED_STREAM. On the client
    /// side: the most streams we open at once, however many the server allows.
    /// Clamped to at least 1. Default 100.
    pub max_concurrent_streams: u32,
    /// SETTINGS_INITIAL_WINDOW_SIZE: our per-stream receive window. Default 65535.
    pub initial_window_size: u32,
    /// Our connection-level receive window, reached with one WINDOW_UPDATE at
    /// start. Clamped to `[65535, 2^31-1]`. Default 1 MiB.
    ///
    /// This is also the most request-body data one connection can make us hold before
    /// the proxy has forwarded it (`Connection::consumed`), so it bounds memory per client: 16 MiB × 10 000 clients would be 160 GB.
    pub connection_window_size: u32,
    /// SETTINGS_MAX_FRAME_SIZE. Clamped to `[16384, 2^24-1]`. Default 16384.
    pub max_frame_size: u32,
    /// SETTINGS_MAX_HEADER_LIST_SIZE. Default 64 KiB.
    pub max_header_list_size: u32,
    /// Streams the peer may open on one connection. The stream that reaches the limit is served,
    /// then a graceful GOAWAY sends the client to a new connection. `None`: no limit.
    pub max_total_streams: Option<u32>,
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL: a client may open a stream for another protocol, such as
    /// WebSocket (RFC 8441). Only a server says so. Default false.
    pub connect_protocol: bool,
    /// SETTINGS_HEADER_TABLE_SIZE, also the local HPACK table bound. Clamped to
    /// at most 1 MiB, because the peer chooses how much of it to fill. Default 4096.
    pub header_table_size: u32,
    /// Bytes of one header block (HEADERS plus CONTINUATION payload, before
    /// HPACK decoding). Default 128 KiB.
    pub max_header_block_bytes: usize,
    /// Fields in one header block. Default 256.
    pub max_header_fields: usize,
    /// Events not yet taken with `poll_event`. `feed` stops consuming input at
    /// this count. Default 1024.
    pub max_pending_events: usize,
    /// Bytes waiting in `pending_output`. At this size `feed` stops consuming input and
    /// `send_data` stops taking data: it bounds what a peer that does not read can make us
    /// hold. Default 256 KiB.
    pub max_pending_output: usize,
    /// Abuse limits.
    pub abuse: AbuseLimits,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 100,
            initial_window_size: 65_535,
            connection_window_size: 1024 * 1024,
            max_frame_size: 16_384,
            max_header_list_size: 64 * 1024,
            header_table_size: 4096,
            max_total_streams: None,
            connect_protocol: false,
            max_header_block_bytes: 128 * 1024,
            max_header_fields: 256,
            max_pending_events: 1024,
            max_pending_output: 256 * 1024,
            abuse: AbuseLimits::default(),
        }
    }
}

impl Settings {
    /// Defaults for the client side of a connection that carries requests of many users.
    ///
    /// The connection window is the sum of the stream windows, so it is never the limit: a user
    /// who reads slowly stops one stream, not the others on the connection.
    pub fn client() -> Self {
        const STREAMS: u32 = 100;
        const WINDOW: u32 = 128 * 1024;
        Self {
            max_concurrent_streams: STREAMS,
            initial_window_size: WINDOW,
            connection_window_size: STREAMS * WINDOW,
            abuse: AbuseLimits {
                // A failed connection fails everyone on it, and an overloaded server has honest
                // reasons to refuse many streams at once.
                peer_resets_per_window: 1000,
                own_resets_per_window: 1000,
                glitches_threshold: 1000,
                ..AbuseLimits::default()
            },
            ..Self::default()
        }
    }
}

/// Counted limits. Each window is a fixed (tumbling) window of `window_ms`.
/// Exceeding a per-window limit closes the connection with ENHANCE_YOUR_CALM.
///
/// Fixed windows allow up to twice the limit across a window boundary. That is
/// an accepted trade-off for a limit that is cheap, deterministic and testable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbuseLimits {
    /// Length of the counting window, in milliseconds. Default 1000.
    pub window_ms: u64,
    /// RST_STREAM frames received from the peer per window (Rapid Reset,
    /// CVE-2023-44487). Default 100.
    pub peer_resets_per_window: u32,
    /// Stream resets we sent because of peer errors or refusals (MadeYouReset
    /// style). Default 100.
    pub own_resets_per_window: u32,
    /// SETTINGS frames (not ACKs) per window. Default 32.
    pub settings_per_window: u32,
    /// PING frames (not ACKs) per window. Default 100.
    pub pings_per_window: u32,
    /// PRIORITY frames, plus HEADERS that carry priority, per window. Default 100.
    pub priority_per_window: u32,
    /// Empty DATA or empty HEADERS/CONTINUATION frames without END_STREAM per
    /// window (CVE-2019-9518). Default 100.
    pub empty_frames_per_window: u32,
    /// CONTINUATION frames allowed after one HEADERS (CVE-2024-27316). Default 32.
    pub max_continuation_frames: u32,
    /// Glitches ([`Connection::glitches`](crate::Connection::glitches)) in the life of a
    /// connection before it closes. At 3/4 of this value a graceful GOAWAY is sent, and new
    /// streams are refused. Default 100.
    pub glitches_threshold: u32,
    /// Time allowed for the peer to ACK our SETTINGS. The clock starts at the
    /// first `feed` or `tick` after the SETTINGS was queued. Default 10 s.
    pub settings_ack_timeout_ms: u64,
}

impl Default for AbuseLimits {
    fn default() -> Self {
        Self {
            window_ms: 1000,
            peer_resets_per_window: 100,
            own_resets_per_window: 100,
            settings_per_window: 32,
            pings_per_window: 100,
            priority_per_window: 100,
            empty_frames_per_window: 100,
            max_continuation_frames: 32,
            glitches_threshold: 100,
            settings_ack_timeout_ms: 10_000,
        }
    }
}
