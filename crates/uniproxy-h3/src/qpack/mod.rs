//! QPACK (RFC 9204) for a connection with no dynamic table. We advertise a capacity of 0 and
//! blocked streams of 0, and never insert, so no field section refers to the dynamic table, no
//! stream blocks, and the decoder keeps no state the peer can grow.

mod decode;
mod encode;
mod static_table;
mod streams;

pub(crate) use decode::{DecodeError, Limits, decode_section};
pub(crate) use encode::encode_section;
pub(crate) use streams::{DecoderStream, encoder_stream_bytes_ok};

#[cfg(test)]
mod tests;
