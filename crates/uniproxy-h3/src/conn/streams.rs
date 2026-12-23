//! What the connection keeps per stream, and the stream id rules (RFC 9000 section 2.1).

use super::control::Control;
use super::request::Request;
use crate::qpack::DecoderStream;
use crate::varint::VarintReader;

/// One stream the connection holds. Streams that ended are not held: they are tombstones.
pub(crate) enum Slot {
    /// A request stream, in either direction of the request.
    Request(Box<Request>),
    /// A peer unidirectional stream whose type is not complete yet.
    Pending(VarintReader),
    /// The peer's control stream.
    Control(Box<Control>),
    /// The peer's QPACK encoder stream: it may carry only Set Dynamic Table Capacity 0.
    Encoder,
    /// The peer's QPACK decoder stream.
    Decoder(DecoderStream),
}

/// Bit 1 of a stream id: set for unidirectional streams.
pub(crate) fn is_uni(id: u64) -> bool {
    id & 2 == 2
}
