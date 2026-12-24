//! Settings we advertise, the resource bounds, and the counted abuse limits.

/// Settings advertised to the peer and the local bounds. Values outside the protocol range
/// are clamped where the field says so, so construction never fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// SETTINGS_MAX_FIELD_SECTION_SIZE: what we accept of one field section (RFC 9114 4.2.2:
    /// the sum over fields of name length, value length and 32). Also the bound of the
    /// decoder. Default 64 KiB.
    pub max_field_section_size: u64,
    /// Fields in one field section. Checked while decoding. Default 256.
    pub max_field_count: usize,
    /// Bytes of one HEADERS payload before QPACK decoding. Announced lengths above it are
    /// refused before anything is stored. Default 64 KiB.
    pub max_header_block_bytes: usize,
    /// Bytes of HEADERS payloads that have been announced and are not complete, on all request
    /// streams together. A request beyond it is rejected, and may be sent again. Default 256 KiB.
    pub max_collected_bytes: usize,
    /// Request streams open at once. A stream beyond it is rejected with
    /// H3_REQUEST_REJECTED. On a client: the most it opens at once. Default 100.
    pub max_request_streams: u32,
    /// Requests in the life of a connection; after the last of them the client hears that no more
    /// are taken here. Default: no limit.
    pub max_total_streams: Option<u32>,
    /// Events not yet taken with `poll_event`. No input is taken while this many wait. The end of
    /// a stream and resets may add a few more. Default 1024.
    pub max_pending_events: usize,
    /// Bytes waiting in `poll_output`. While this many wait, `send_data` and `send_headers` take
    /// no more. Default 256 KiB.
    pub max_pending_output: usize,
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL (RFC 9220): a client may send extended CONNECT.
    /// Only a server says so. Default false.
    pub connect_protocol: bool,
    /// Abuse limits.
    pub abuse: AbuseLimits,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_field_section_size: 64 * 1024,
            max_field_count: 256,
            max_header_block_bytes: 64 * 1024,
            max_collected_bytes: 256 * 1024,
            max_request_streams: 100,
            max_total_streams: None,
            max_pending_events: 1024,
            max_pending_output: 256 * 1024,
            connect_protocol: false,
            abuse: AbuseLimits::default(),
        }
    }
}

impl Settings {
    /// Defaults for the client side of a connection that carries requests of many users: a
    /// failed connection fails everyone on it, so the resets allowed per window are higher.
    pub fn client() -> Self {
        Self {
            abuse: AbuseLimits {
                peer_resets_per_window: 1000,
                own_resets_per_window: 1000,
                glitches_threshold: 1000,
                ..AbuseLimits::default()
            },
            ..Self::default()
        }
    }
}

/// Counted limits. Each window is a fixed (tumbling) window of `window_ms`; exceeding a limit
/// closes the connection with H3_EXCESSIVE_LOAD. The time is passed in by the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbuseLimits {
    /// Length of the counting window in milliseconds. Default 1000.
    pub window_ms: u64,
    /// Requests or responses that the peer has given up per window, with RESET_STREAM or with
    /// STOP_SENDING (the Rapid Reset pattern). Default 100.
    pub peer_resets_per_window: u32,
    /// Resets this side sent because of a protocol error or a refusal. Default 100.
    pub own_resets_per_window: u32,
    /// Control stream frames that have no effect on the connection (GOAWAY, CANCEL_PUSH,
    /// MAX_PUSH_ID) per window. Default 32.
    pub control_frames_per_window: u32,
    /// Frames of zero length, of any type, per window: they cost the peer a header and us a
    /// dispatch. Default 100.
    pub empty_frames_per_window: u32,
    /// Frames of unknown or reserved type per window; they are skipped, not stored. Default 100.
    pub unknown_frames_per_window: u32,
    /// Unidirectional streams of an unknown type per window. Each is stopped. Default 16.
    pub unknown_streams_per_window: u32,
    /// Glitches ([`Connection::glitches`](crate::Connection::glitches)) in the life of a
    /// connection before it closes. At 3/4 of this value the peer hears that no more requests are
    /// taken here. Default 100.
    pub glitches_threshold: u32,
}

impl Default for AbuseLimits {
    fn default() -> Self {
        Self {
            window_ms: 1000,
            peer_resets_per_window: 100,
            own_resets_per_window: 100,
            control_frames_per_window: 32,
            empty_frames_per_window: 100,
            unknown_frames_per_window: 100,
            unknown_streams_per_window: 16,
            glitches_threshold: 100,
        }
    }
}
