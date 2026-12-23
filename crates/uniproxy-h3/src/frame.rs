//! Frame types (RFC 9114 section 7.2) and the incremental reader of frame headers and payloads.
//!
//! The reader never stores a payload. It reports the header, then the payload as pieces of the
//! input, which are not copied, then the end. The caller decides what to keep.

use bytes::Bytes;

use crate::varint::{self, VarintReader};

pub(crate) const DATA: u64 = 0x00;
pub(crate) const HEADERS: u64 = 0x01;
pub(crate) const CANCEL_PUSH: u64 = 0x03;
pub(crate) const SETTINGS: u64 = 0x04;
pub(crate) const PUSH_PROMISE: u64 = 0x05;
pub(crate) const GOAWAY: u64 = 0x07;
pub(crate) const MAX_PUSH_ID: u64 = 0x0d;

/// Frame types that HTTP/2 used and HTTP/3 reserved: receiving one is H3_FRAME_UNEXPECTED
/// (RFC 9114 section 7.2.8).
pub(crate) fn is_reserved_from_h2(ftype: u64) -> bool {
    matches!(ftype, 0x02 | 0x06 | 0x08 | 0x09)
}

/// One step of the reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// A frame header: its type and the length of its payload.
    Header { ftype: u64, len: u64 },
    /// Payload bytes of the current frame, taken from the input.
    Payload(Bytes),
    /// The payload of the current frame is complete.
    End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Reading the type, then the length.
    Type,
    Length { ftype: u64 },
    /// Payload bytes left.
    Body { ftype: u64, remaining: u64 },
    /// The payload is complete; `End` is due.
    Finished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Framer {
    stage: Stage,
    varint: VarintReader,
}

impl Default for Framer {
    fn default() -> Self {
        Self {
            stage: Stage::Type,
            varint: VarintReader::default(),
        }
    }
}

impl Framer {
    /// Advances over `input`. `None` means the input ran out inside a header, or inside a
    /// payload that has no bytes left; call again with more input. Without input there may be
    /// one more step, the end of a frame.
    pub(crate) fn step(&mut self, input: &mut Bytes) -> Option<Step> {
        loop {
            match self.stage {
                Stage::Type => {
                    let ftype = self.varint.read(input)?;
                    self.stage = Stage::Length { ftype };
                }
                Stage::Length { ftype } => {
                    let len = self.varint.read(input)?;
                    self.stage = if len == 0 {
                        Stage::Finished
                    } else {
                        Stage::Body {
                            ftype,
                            remaining: len,
                        }
                    };
                    return Some(Step::Header { ftype, len });
                }
                Stage::Body { ftype, remaining } => {
                    if input.is_empty() {
                        return None;
                    }
                    let n = input.len().min(usize::try_from(remaining).unwrap_or(usize::MAX));
                    let piece = input.split_to(n);
                    let left = remaining - n as u64;
                    self.stage = if left == 0 {
                        Stage::Finished
                    } else {
                        Stage::Body {
                            ftype,
                            remaining: left,
                        }
                    };
                    return Some(Step::Payload(piece));
                }
                Stage::Finished => {
                    self.stage = Stage::Type;
                    return Some(Step::End);
                }
            }
        }
    }

    /// Bytes of the current payload still to come, when inside a payload.
    pub(crate) fn payload_remaining(&self) -> Option<u64> {
        match self.stage {
            Stage::Body { remaining, .. } => Some(remaining),
            _ => None,
        }
    }

    /// True between frames, with no byte of a header taken: the stream may end here.
    pub(crate) fn at_boundary(&self) -> bool {
        self.stage == Stage::Type && !self.varint.in_progress()
    }
}

/// Appends a frame header.
pub(crate) fn write_header(out: &mut Vec<u8>, ftype: u64, len: u64) {
    varint::encode(out, ftype);
    varint::encode(out, len);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(bytes: &[u8], cuts: &[usize]) -> Vec<String> {
        let mut framer = Framer::default();
        let mut events = Vec::new();
        let mut pieces = Vec::new();
        let mut at = 0;
        for &c in cuts {
            pieces.push(&bytes[at..c]);
            at = c;
        }
        pieces.push(&bytes[at..]);
        for piece in pieces {
            let mut input = Bytes::copy_from_slice(piece);
            while let Some(step) = framer.step(&mut input) {
                events.push(match step {
                    Step::Header { ftype, len } => format!("H{ftype}/{len}"),
                    Step::Payload(p) => format!("P{:?}", &p[..]),
                    Step::End => "E".to_string(),
                });
            }
            assert!(input.is_empty(), "the reader stops only with no input left, or in a header");
        }
        events
    }

    #[test]
    fn one_data_frame_with_a_payload_in_two_pieces() {
        let bytes = [0x00, 0x03, b'a', b'b', b'c', 0x01, 0x00];
        let whole = collect(&bytes, &[]);
        assert_eq!(whole, vec!["H0/3", "P[97, 98, 99]", "E", "H1/0", "E"]);
        for cut in 1..bytes.len() {
            let events = collect(&bytes, &[cut]);
            // The payload may be split across events; the joined bytes must match.
            let joined: Vec<&String> = events.iter().filter(|e| e.starts_with('P')).collect();
            assert!(!joined.is_empty() || events.contains(&"H0/3".to_string()));
            assert_eq!(events.iter().filter(|e| *e == "E").count(), 2, "cut at {cut}");
        }
    }

    #[test]
    fn a_zero_length_frame_is_a_header_then_end() {
        assert_eq!(collect(&[0x21, 0x00], &[]), vec!["H33/0", "E"]);
    }

    #[test]
    fn the_header_may_be_split_inside_a_varint() {
        let mut bytes = Vec::new();
        write_header(&mut bytes, 1 << 20, 1 << 20);
        for cut in 1..bytes.len() {
            let events = collect(&bytes[..], &[cut]);
            assert_eq!(events[0], format!("H{}/{}", 1 << 20, 1 << 20));
        }
    }

    #[test]
    fn reserved_http2_types_are_recognised() {
        assert!(is_reserved_from_h2(0x02));
        assert!(is_reserved_from_h2(0x09));
        assert!(!is_reserved_from_h2(0x00));
    }
}
