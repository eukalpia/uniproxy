//! Streaming decoder of `gzip` and `deflate`: compressed bytes in, plain bytes out, a bounded piece at a
//! time. A thousand bytes may become a million: whoever feeds this decides when to go on.
//!
//! It is strict. A body that ends early, that has a wrong checksum or something behind its end is an
//! error: what one side reads and the other does not see is where attacks hide.

use std::fmt;

use flate2::{Crc, Decompress, FlushDecompress, Status};

use crate::Algo;

/// Plain bytes that one [`Decoder::decode`] gives at most (or as many as there is room for in `out`
/// already, if that is more).
pub const STEP: usize = 64 * 1024;

/// Longest optional gzip filename or comment (RFC 1952 2.3.1).
const MAX_HEADER_TEXT: usize = 8 * 1024;

/// Consecutive empty gzip members allowed in one stream.
const MAX_EMPTY_MEMBERS: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// This is not what the coding says, or its checksum is wrong.
    Corrupt,
    /// It ends in the middle.
    Truncated,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DecodeError::Corrupt => "the compressed body is corrupt",
            DecodeError::Truncated => "the compressed body is cut short",
        })
    }
}

impl std::error::Error for DecodeError {}

/// What one step has done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decoded {
    /// So much of the input is used up.
    pub used: usize,
    /// There may be more to come out before more has to go in.
    pub more: bool,
}

/// Where in the body the next byte is.
enum Stage {
    /// Nothing has come yet.
    Start,
    /// In the header of a gzip member.
    Head(Header),
    /// `deflate` is with the header of zlib, or, against the RFC, without it: its first two bytes tell.
    /// This is the first.
    Which(u8),
    Data,
    /// In the checksum and the length behind a gzip member: those that have come, and how many.
    Tail([u8; 8], usize),
    /// It may end here.
    Over,
}

pub struct Decoder {
    algo: Algo,
    inflate: Decompress,
    stage: Stage,
    /// Of the gzip member so far. (Its length is in it as well.)
    crc: Crc,
    /// Whether the current gzip member has produced any plain bytes.
    member_nonempty: bool,
    /// Consecutive empty gzip members finished so far.
    empty_members: u8,
}

impl Decoder {
    /// `None`: it is not one of those that are decoded here.
    pub fn new(algo: Algo) -> Option<Decoder> {
        let zlib = match algo {
            Algo::Gzip => false,
            Algo::Deflate => true,
            Algo::Brotli => return None,
        };
        Some(Decoder {
            algo,
            inflate: Decompress::new(zlib),
            stage: Stage::Start,
            crc: Crc::new(),
            member_nonempty: false,
            empty_members: 0,
        })
    }

    /// Decodes some of `input` into the end of `out`.
    pub fn decode(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<Decoded, DecodeError> {
        let mut used = 0;
        loop {
            if let Stage::Data = self.stage {
                used += self.inflate(&input[used..], out)?;
                // With no room left there may be more; with some left it waits for input.
                if let Stage::Data = self.stage {
                    let full = out.len() == out.capacity();
                    if full || used == input.len() {
                        return Ok(Decoded { used, more: full });
                    }
                    continue;
                }
            }
            let Some(&byte) = input.get(used) else { return Ok(Decoded { used, more: false }) };
            used += 1;
            self.framing(byte, out)?;
        }
    }

    /// The body has ended.
    pub fn finish(&self) -> Result<(), DecodeError> {
        match self.stage {
            Stage::Start | Stage::Over => Ok(()),
            _ => Err(DecodeError::Truncated),
        }
    }

    /// One byte that is not data.
    fn framing(&mut self, byte: u8, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        match (&mut self.stage, self.algo) {
            // A gzip body may be several members, one after the other.
            (Stage::Start | Stage::Over, Algo::Gzip) => {
                let mut header = Header::default();
                header.take(byte)?;
                self.stage = Stage::Head(header);
            }
            (Stage::Start, _) => self.stage = Stage::Which(byte),
            (Stage::Head(header), _) => {
                if header.take(byte)? {
                    self.inflate.reset(false);
                    self.crc.reset();
                    self.member_nonempty = false;
                    self.stage = Stage::Data;
                }
            }
            (Stage::Which(first), _) => {
                let both = [*first, byte];
                let zlib = both[0] & 0x0f == 8 && u16::from_be_bytes(both).is_multiple_of(31);
                self.inflate.reset(zlib);
                self.stage = Stage::Data;
                // (Two bytes make one at most. With no room at all they would not be taken.)
                out.reserve_exact(8);
                if self.inflate(&both, out)? != both.len() {
                    return Err(DecodeError::Corrupt);
                }
            }
            (Stage::Tail(tail, n), _) => {
                tail[*n] = byte;
                *n += 1;
                if *n == tail.len() {
                    let [a, b, c, d, e, f, g, h] = *tail;
                    if (u32::from_le_bytes([a, b, c, d]), u32::from_le_bytes([e, f, g, h])) != (self.crc.sum(), self.crc.amount()) {
                        return Err(DecodeError::Corrupt);
                    }
                    if self.member_nonempty {
                        self.empty_members = 0;
                    } else {
                        self.empty_members += 1;
                        if self.empty_members > MAX_EMPTY_MEMBERS {
                            return Err(DecodeError::Corrupt);
                        }
                    }
                    self.stage = Stage::Over;
                }
            }
            (Stage::Over | Stage::Data, _) => return Err(DecodeError::Corrupt),
        }
        Ok(())
    }

    /// Returns how much of `input` is used up.
    fn inflate(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<usize, DecodeError> {
        if out.len() == out.capacity() {
            out.reserve_exact(STEP.saturating_sub(out.len()));
        }
        let (had, before) = (out.len(), self.inflate.total_in());
        let status = self.inflate.decompress_vec(input, out, FlushDecompress::None).map_err(|_| DecodeError::Corrupt)?;
        let used = (self.inflate.total_in() - before) as usize;
        if self.algo == Algo::Gzip && out.len() > had {
            self.crc.update(&out[had..]);
            self.member_nonempty = true;
        }
        if status == Status::StreamEnd {
            self.stage = if self.algo == Algo::Gzip { Stage::Tail([0; 8], 0) } else { Stage::Over };
        } else if used == 0 && !input.is_empty() && out.len() == had && out.len() < out.capacity() {
            // Neither input nor room is missing: this must not go on for ever.
            return Err(DecodeError::Corrupt);
        }
        Ok(used)
    }
}

impl fmt::Debug for Decoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder").field("algo", &self.algo).finish_non_exhaustive()
    }
}

/// The header of a gzip member (RFC 1952 2.3), a byte at a time.
#[derive(Default)]
struct Header {
    /// Of its ten fixed bytes, and of the counts and the checksum behind them, how many have come.
    fixed: usize,
    flags: u8,
    part: Part,
    left: usize,
}

/// The optional parts in their order.
#[derive(Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    #[default]
    Fixed,
    ExtraLength,
    Extra,
    Name,
    Comment,
    Checksum,
    Over,
}

impl Header {
    /// Whether this byte was the last one.
    fn take(&mut self, byte: u8) -> Result<bool, DecodeError> {
        match self.part {
            Part::Fixed => {
                match (self.fixed, byte) {
                    (0, 0x1f) | (1, 0x8b) | (2, 8) | (4.., _) => {}
                    // The upper three flags are reserved, and nobody knows what they mean.
                    (3, flags) if flags & 0xe0 == 0 => self.flags = flags,
                    _ => return Err(DecodeError::Corrupt),
                }
                self.fixed += 1;
                if self.fixed == 10 {
                    self.next();
                }
            }
            // Two bytes, the low one first.
            Part::ExtraLength => {
                self.left = self.left >> 8 | usize::from(byte) << 8;
                self.fixed += 1;
                if self.fixed == 12 {
                    self.next();
                }
            }
            Part::Extra => {
                self.left -= 1;
                if self.left == 0 {
                    self.next();
                }
            }
            Part::Name | Part::Comment if byte != 0 => {
                self.left += 1;
                if self.left > MAX_HEADER_TEXT {
                    return Err(DecodeError::Corrupt);
                }
            }
            Part::Name | Part::Comment => self.next(),
            Part::Checksum => {
                self.left += 1;
                if self.left == 2 {
                    self.next();
                }
            }
            Part::Over => return Err(DecodeError::Corrupt),
        }
        Ok(self.part == Part::Over)
    }

    /// Goes to the next part that there is.
    fn next(&mut self) {
        let has = |flag: u8| self.flags & flag != 0;
        let parts = [
            (Part::ExtraLength, has(4)),
            (Part::Extra, has(4) && self.left > 0),
            (Part::Name, has(8)),
            (Part::Comment, has(16)),
            (Part::Checksum, has(2)),
        ];
        self.part = parts.into_iter().find(|(part, there)| *part > self.part && *there).map_or(Part::Over, |(part, _)| part);
        if self.part != Part::Extra {
            self.left = 0;
        }
    }
}
