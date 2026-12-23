//! HPACK header compression (RFC 7541). Sans-IO.
//!
//! Decoding reports failures as `HpackError`, which the connection layer must
//! treat as a connection error of type COMPRESSION_ERROR: the dynamic table is
//! shared state, so after any failure the connection cannot continue.

use crate::error::{ErrorCode, H2Error};

mod decoder;
mod encoder;
mod huffman;
mod integer;
mod table;
mod tables;
#[cfg(test)]
mod tests;

pub use decoder::{DecodeLimits, Decoder};
pub use encoder::{Encoder, Indexing};

/// The codings that HPACK and QPACK share (RFC 7541 sections 5.1 and 5.2, RFC 9204 section 4.1):
/// prefixed integers and the Huffman code of Appendix B. The QPACK codec of uniproxy-h3 uses them.
pub mod coding {
    pub use super::huffman::{
        DecodeFailure, decode as huffman_decode, encode as huffman_encode,
        encoded_len as huffman_encoded_len,
    };
    pub use super::integer::{decode_int, encode_int};
}

/// Per-entry overhead of the dynamic table and of the header list size (RFC 7541 section 4.1, RFC 9113 section 6.5.2).
pub const ENTRY_OVERHEAD: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HpackError {
    /// Input ended in the middle of an instruction or string.
    Truncated,
    /// An integer does not fit in 32 bits, or has too many continuation bytes.
    IntegerOverflow,
    /// Index 0 where not allowed, or beyond the static and dynamic tables.
    InvalidIndex,
    /// Dynamic table size update above the limit set by the local SETTINGS.
    SizeUpdateTooLarge,
    /// Dynamic table size update after the first header field representation.
    SizeUpdateNotAtStart,
    /// Malformed Huffman data: EOS inside a string, bad padding, or padding longer than 7 bits.
    InvalidHuffman,
    /// A single field exceeds `DecodeLimits::max_header_size`.
    HeaderTooLarge,
    /// The header list exceeds `DecodeLimits::max_header_list_size`.
    HeaderListTooLarge,
    /// More fields than `DecodeLimits::max_headers`.
    TooManyHeaders,
}

impl std::fmt::Display for HpackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Truncated => "truncated HPACK block",
            Self::IntegerOverflow => "HPACK integer overflow",
            Self::InvalidIndex => "invalid HPACK index",
            Self::SizeUpdateTooLarge => "dynamic table size update above the advertised limit",
            Self::SizeUpdateNotAtStart => "dynamic table size update after a header field",
            Self::InvalidHuffman => "invalid Huffman-coded string",
            Self::HeaderTooLarge => "header field too large",
            Self::HeaderListTooLarge => "header list too large",
            Self::TooManyHeaders => "too many header fields",
        };
        f.write_str(s)
    }
}

impl std::error::Error for HpackError {}

impl From<HpackError> for H2Error {
    fn from(_: HpackError) -> Self {
        H2Error::connection(ErrorCode::COMPRESSION_ERROR)
    }
}
