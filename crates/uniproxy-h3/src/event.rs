//! What the machine tells the application (`poll_event`) and what the transport must do
//! (`poll_output`).

use bytes::Bytes;

use crate::error::ErrorCode;

/// One header field as `(name, value)`. Request and response fields come with pseudo-headers
/// first, in the order received.
pub type HeaderField = (Vec<u8>, Vec<u8>);

/// Something the application must act on. Stream numbers are QUIC stream ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A request (server side). `end_stream` is set when the request has no content and no
    /// trailers.
    Request {
        stream: u64,
        headers: Vec<HeaderField>,
        end_stream: bool,
    },
    /// A response head (client side). An interim (1xx) one never has `end_stream`, and another
    /// head follows.
    Response {
        stream: u64,
        headers: Vec<HeaderField>,
        end_stream: bool,
    },
    /// A piece of content as it arrived, without its frame header. An empty piece may carry
    /// `end_stream`. Content is never collected: each DATA frame, or part of one, is an event.
    Data {
        stream: u64,
        data: Bytes,
        end_stream: bool,
    },
    /// Trailers. The last event of the stream's message.
    Trailers {
        stream: u64,
        headers: Vec<HeaderField>,
    },
    /// The stream was reset, by the peer (`by_peer`) or by this side after a protocol error or a
    /// refusal. Both of its directions are over, and the work for it should be cancelled.
    Reset {
        stream: u64,
        code: ErrorCode,
        by_peer: bool,
    },
    /// The server does not want the rest of our request (client side). Its response may still
    /// come: a server may answer without having read all (RFC 9114 section 4.1).
    Stopped { stream: u64, code: ErrorCode },
    /// The peer sent GOAWAY. On a client it is the first request stream the server did not
    /// process; on a server it is the first push ID the client refuses (no pushes exist here).
    GoAway { last_stream_id: u64 },
    /// The connection failed. The same code is in `Output::Close`.
    ConnectionError {
        code: ErrorCode,
        reason: &'static str,
    },
}

/// What the transport must do, in order. Bytes of one stream are in order; the order between
/// streams is the order of the queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Open this stream. Unidirectional when the id has bit 1 set (RFC 9000 section 2.1).
    Open { stream: u64 },
    /// Bytes for a stream. `fin` ends the stream after them.
    Data {
        stream: u64,
        data: Bytes,
        fin: bool,
    },
    /// Reset the sending part of the stream (RESET_STREAM) with this code.
    Reset { stream: u64, code: ErrorCode },
    /// Stop reading the stream (STOP_SENDING) with this code.
    StopSending { stream: u64, code: ErrorCode },
    /// Close the connection (CONNECTION_CLOSE) with this code. Nothing follows it.
    Close {
        code: ErrorCode,
        reason: &'static str,
    },
}
