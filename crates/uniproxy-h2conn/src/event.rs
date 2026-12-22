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
    /// A response head (client side). `:status` comes first. An interim (1xx) one never has
    /// `end_stream`, and another follows.
    Response {
        stream: u32,
        headers: Vec<HeaderField>,
        end_stream: bool,
    },
    /// A chunk of a body, with padding removed. `end_stream` is set on the
    /// last chunk, which may be empty. Report the bytes with `Connection::consumed`
    /// once they are out of memory: only then may the peer send more.
    Data {
        stream: u32,
        data: Vec<u8>,
        end_stream: bool,
    },
    /// Trailers. Always the last event of what the peer sends on the stream.
    Trailers {
        stream: u32,
        headers: Vec<HeaderField>,
    },
    /// The stream was reset. `by_peer` is true for a RST_STREAM from the peer, and
    /// false when this side reset the stream (a protocol error, a refusal, or a
    /// content-length mismatch). The work for the stream should be cancelled.
    ///
    /// On the client side REFUSED_STREAM by the peer means that the server has not looked at
    /// the request (also when its GOAWAY says so): it can be sent again (RFC 9113 8.7).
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
