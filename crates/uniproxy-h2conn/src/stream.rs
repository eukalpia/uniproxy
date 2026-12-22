//! Per-stream state (RFC 9113 section 5.1, without idle, reserved and closed).
//! A stream is removed from the table when both sides have finished; a stream
//! reset by either side is removed and remembered only as a tombstone.

/// Which sides of the stream are still open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    /// Both sides may send.
    Open,
    /// The peer sent END_STREAM. We may still send.
    HalfClosedRemote,
    /// We sent END_STREAM. The peer may still send.
    HalfClosedLocal,
}

#[derive(Debug)]
pub(crate) struct Stream {
    pub(crate) state: State,
    /// Bytes the peer may still send on this stream (our receive window).
    pub(crate) recv_window: i64,
    /// Released to the peer by the application but not yet returned in a
    /// WINDOW_UPDATE. Sent once it reaches half the initial window.
    pub(crate) recv_credit: u32,
    /// Bytes we may still send on this stream (the peer's receive window).
    pub(crate) send_window: i64,
    /// True after `send_data` accepted less than it was given. Cleared when a
    /// WINDOW_UPDATE makes the stream writable again, which emits `Writable`.
    pub(crate) send_blocked: bool,
    /// Our head was sent: the response, or on the client side the request.
    pub(crate) head_sent: bool,
    /// The peer's (final) head has arrived.
    pub(crate) head_received: bool,
    /// The request was a HEAD: its response has no body, whatever `content-length` says.
    pub(crate) head_request: bool,
    /// How long the peer's body must be: its valid content-length field, if it had one.
    pub(crate) content_length: Option<u64>,
    /// Body bytes received so far, for the content-length check.
    pub(crate) received: u64,
}

impl Stream {
    pub(crate) fn new(recv_window: u32, send_window: i64) -> Self {
        Self {
            state: State::Open,
            recv_window: i64::from(recv_window),
            recv_credit: 0,
            send_window,
            send_blocked: false,
            head_sent: false,
            head_received: false,
            head_request: false,
            content_length: None,
            received: 0,
        }
    }
}
