//! Events the caller takes with `Connection::poll_event`.

use uniproxy_h2::ErrorCode;

/// One header field as `(name, value)`. Request fields come with pseudo-headers
/// first, in the order received.
pub type HeaderField = (Vec<u8>, Vec<u8>);

/// Something the application must act on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A request. Pseudo-headers are validated and come first. `end_stream` is set
    /// when the request has no body and no trailers.
    Request {
        stream: u32,
        headers: Vec<HeaderField>,
        end_stream: bool,
    },
    /// A chunk of request body, with padding removed. `end_stream` is set on the
    /// last chunk, which may be empty. Report the bytes with `Connection::consumed`
    /// once they are out of memory: only then may the peer send more.
    Data {
        stream: u32,
        data: Vec<u8>,
        end_stream: bool,
    },
    /// Request trailers. Always the last event of the stream's request side.
    Trailers {
        stream: u32,
        headers: Vec<HeaderField>,
    },
    /// The stream was reset. `by_peer` is true for a RST_STREAM from the peer, and
    /// false when this server reset the stream (a protocol error, a refusal, or a
    /// content-length mismatch). The upstream work for the stream should be cancelled.
    Reset {
        stream: u32,
        code: ErrorCode,
        by_peer: bool,
    },
    /// The peer sent GOAWAY.
    GoAway {
        last_stream_id: u32,
        code: ErrorCode,
    },
    /// The stream can send again: its window is open and the output has room. Call `send_data`
    /// again.
    Writable { stream: u32 },
}
