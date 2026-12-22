//! Incremental decoder for the `chunked` transfer coding (RFC 9112 section 7.1).
//!
//! The decoder is a byte-at-a-time state machine. Its result does not depend on how the
//! input is split across calls. Body bytes are returned as ranges of the caller's input, so
//! nothing is copied and nothing is allocated.

use core::ops::Range;

use crate::lex::{CR, HTAB, LF, SP, is_field_value_byte, is_tchar, trim_ows};
use crate::{H1Error, Header, Limits};

/// Largest number of bytes allowed on one chunk-size line after the size digits
/// (extensions, `;`, and BWS together).
const MAX_EXTENSION_BYTES: usize = 4096;

/// Result of one [`ChunkedDecoder::decode`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// Bytes of the input consumed by this call.
    pub consumed: usize,
    /// Decoded body bytes, as a range of the input passed to this call.
    pub data: Option<Range<usize>>,
    /// True once the last chunk and trailer section are fully consumed.
    pub done: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Reading the hex digits of a chunk size.
    Size,
    /// After the size digits, reading BWS before `;` or CRLF.
    SizeWs,
    /// After `;`, expecting an extension name or BWS.
    Ext,
    /// Inside an extension name token.
    ExtName,
    /// After an extension name, expecting BWS, `=`, `;`, or CRLF.
    ExtAfterName,
    /// After `=`, expecting BWS or a value.
    ExtValueStart,
    /// Inside an extension token value.
    ExtToken,
    /// Inside a quoted-string value.
    ExtQuoted,
    /// After a backslash inside a quoted-string.
    ExtQuotedEscape,
    /// After an extension value, expecting BWS, `;`, or CRLF.
    ExtAfterValue,
    /// CR seen at the end of a size line, expecting LF.
    SizeLf,
    /// Inside chunk data. Bytes are counted in `remaining`, so decode handles this state.
    Data,
    /// Chunk data finished, expecting CR.
    DataCr,
    /// CR seen after chunk data, expecting LF.
    DataLf,
    /// Start of a trailer line (or the blank line that ends the trailer section).
    TrailerStart,
    /// Inside a trailer field name.
    TrailerName,
    /// After a trailer name that held whitespace or a bad byte. Waits for the colon or CR.
    TrailerNameBad {
        /// True when the name had SP or HTAB, which gives `WhitespaceBeforeColon`.
        whitespace: bool,
    },
    /// Inside a trailer field value.
    TrailerValue,
    /// CR at the end of a trailer field line, expecting LF.
    TrailerLf,
    /// CR at the start of a line (the blank line), expecting LF.
    TrailerEndLf,
    /// The last chunk and trailer section are consumed.
    Done,
}

/// Incremental decoder for a `chunked` body.
///
/// Call [`decode`](Self::decode) with the bytes you have. It consumes what it can and
/// returns any body bytes as a range of that input. Call it again with the bytes it did not
/// consume and any newly received input.
///
/// Trailer fields are validated. They are discarded, unless the decoder was made to keep them
/// ([`keeping_trailers`](Self::keeping_trailers)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkedDecoder {
    limits: Limits,
    state: State,
    /// Accumulated chunk size.
    size: u64,
    /// Number of hex digits in the current chunk size.
    digits: u32,
    /// Bytes after the size digits on the current size line, excluding CR.
    extension_bytes: usize,
    /// Body bytes still to come in the current chunk.
    remaining: u64,
    /// Bytes consumed in the trailer section, counted against `max_head_bytes`.
    trailer_bytes: usize,
    /// Trailer fields seen so far, counted against `max_headers`.
    trailer_fields: usize,
    /// Length of the current trailer field name.
    name_len: usize,
    /// Length of the current trailer field value, raw and including OWS.
    value_len: usize,
    /// The trailer section so far, as received.
    kept: Option<Vec<u8>>,
}

impl ChunkedDecoder {
    /// Creates a decoder. `limits` bounds the trailer section: `max_head_bytes`,
    /// `max_headers`, `max_header_name_len`, and `max_header_value_len`.
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: State::Size,
            size: 0,
            digits: 0,
            extension_bytes: 0,
            remaining: 0,
            trailer_bytes: 0,
            trailer_fields: 0,
            name_len: 0,
            value_len: 0,
            kept: None,
        }
    }

    /// Like [`new`](Self::new), for a caller that wants the [`trailers`](Self::trailers).
    #[must_use]
    pub fn keeping_trailers(limits: Limits) -> Self {
        Self { kept: Some(Vec::new()), ..Self::new(limits) }
    }

    /// The trailer fields of a body that is `done`, if the decoder keeps them.
    pub fn trailers(&self) -> impl Iterator<Item = Header<'_>> {
        let section = self.kept.as_deref().unwrap_or_default();
        // Every line has passed the checks of `step`: a name, a colon, a value, CRLF.
        section.split(|&b| b == LF).filter_map(|line| {
            let line = line.strip_suffix(&[CR])?;
            let colon = line.iter().position(|&b| b == b':')?;
            Some(Header { name: &line[..colon], value: trim_ows(&line[colon + 1..]) })
        })
    }

    /// Consumes as much of `input` as it can.
    ///
    /// Returns after at most one run of body data, so `data` holds one contiguous range.
    /// Keep calling with `&input[consumed..]` until `done` is set or `consumed` is 0.
    ///
    /// # Errors
    ///
    /// Returns the [`H1Error`] for the first malformed byte. Once this fails, the decoder
    /// state is unspecified and the connection must be closed.
    pub fn decode(&mut self, input: &[u8]) -> Result<Decoded, H1Error> {
        let mut pos = 0;
        loop {
            if self.state == State::Done {
                return Ok(Decoded {
                    consumed: pos,
                    data: None,
                    done: true,
                });
            }
            if pos == input.len() {
                return Ok(Decoded {
                    consumed: pos,
                    data: None,
                    done: false,
                });
            }
            if self.state == State::Data {
                let available = (input.len() - pos) as u64;
                let take = self.remaining.min(available);
                let start = pos;
                // remaining > 0 in Data, because a zero size goes to the trailer.
                pos += take as usize;
                self.remaining -= take;
                if self.remaining == 0 {
                    self.state = State::DataCr;
                }
                return Ok(Decoded {
                    consumed: pos,
                    data: Some(start..pos),
                    done: false,
                });
            }
            let byte = input[pos];
            pos += 1;
            self.step(byte)?;
        }
    }

    /// Feeds one byte to every state except `Data`.
    fn step(&mut self, b: u8) -> Result<(), H1Error> {
        // A bare LF is an error everywhere except where a CR was already seen.
        if b == LF
            && !matches!(
                self.state,
                State::SizeLf | State::DataLf | State::TrailerLf | State::TrailerEndLf
            )
        {
            return Err(H1Error::BareLf);
        }
        if matches!(
            self.state,
            State::TrailerStart
                | State::TrailerName
                | State::TrailerNameBad { .. }
                | State::TrailerValue
                | State::TrailerLf
                | State::TrailerEndLf
        ) {
            self.trailer_bytes += 1;
            if self.trailer_bytes > self.limits.max_head_bytes {
                return Err(H1Error::HeadTooLarge);
            }
            if let Some(kept) = &mut self.kept {
                kept.push(b);
            }
        }
        match self.state {
            State::Size => self.size_digit(b),
            State::SizeWs => {
                // chunk-ext = *( BWS ";" ... ), so BWS must be followed by ';'. CRLF is not allowed here.
                self.count_extension_byte(b)?;
                match b {
                    SP | HTAB => Ok(()),
                    b';' => {
                        self.state = State::Ext;
                        Ok(())
                    }
                    _ => Err(H1Error::InvalidChunkExtension),
                }
            }
            State::Ext => {
                self.count_extension_byte(b)?;
                match b {
                    SP | HTAB => Ok(()),
                    _ if is_tchar(b) => {
                        self.state = State::ExtName;
                        Ok(())
                    }
                    _ => Err(H1Error::InvalidChunkExtension),
                }
            }
            State::ExtName => {
                self.count_extension_byte(b)?;
                match b {
                    _ if is_tchar(b) => Ok(()),
                    SP | HTAB => {
                        self.state = State::ExtAfterName;
                        Ok(())
                    }
                    b'=' => {
                        self.state = State::ExtValueStart;
                        Ok(())
                    }
                    b';' => {
                        self.state = State::Ext;
                        Ok(())
                    }
                    CR => {
                        self.state = State::SizeLf;
                        Ok(())
                    }
                    _ => Err(H1Error::InvalidChunkExtension),
                }
            }
            State::ExtAfterName => {
                self.count_extension_byte(b)?;
                match b {
                    SP | HTAB => Ok(()),
                    b'=' => {
                        self.state = State::ExtValueStart;
                        Ok(())
                    }
                    b';' => {
                        self.state = State::Ext;
                        Ok(())
                    }
                    CR => {
                        self.state = State::SizeLf;
                        Ok(())
                    }
                    _ => Err(H1Error::InvalidChunkExtension),
                }
            }
            State::ExtValueStart => {
                self.count_extension_byte(b)?;
                match b {
                    SP | HTAB => Ok(()),
                    b'"' => {
                        self.state = State::ExtQuoted;
                        Ok(())
                    }
                    _ if is_tchar(b) => {
                        self.state = State::ExtToken;
                        Ok(())
                    }
                    _ => Err(H1Error::InvalidChunkExtension),
                }
            }
            State::ExtToken => {
                self.count_extension_byte(b)?;
                match b {
                    _ if is_tchar(b) => Ok(()),
                    SP | HTAB => {
                        self.state = State::ExtAfterValue;
                        Ok(())
                    }
                    b';' => {
                        self.state = State::Ext;
                        Ok(())
                    }
                    CR => {
                        self.state = State::SizeLf;
                        Ok(())
                    }
                    _ => Err(H1Error::InvalidChunkExtension),
                }
            }
            State::ExtQuoted => {
                self.count_extension_byte(b)?;
                match b {
                    b'"' => {
                        self.state = State::ExtAfterValue;
                        Ok(())
                    }
                    b'\\' => {
                        self.state = State::ExtQuotedEscape;
                        Ok(())
                    }
                    SP | HTAB | 0x21 | 0x23..=0x5b | 0x5d..=0x7e | 0x80..=0xff => Ok(()),
                    _ => Err(H1Error::InvalidChunkExtension),
                }
            }
            State::ExtQuotedEscape => {
                self.count_extension_byte(b)?;
                match b {
                    SP | HTAB | 0x21..=0x7e | 0x80..=0xff => {
                        self.state = State::ExtQuoted;
                        Ok(())
                    }
                    _ => Err(H1Error::InvalidChunkExtension),
                }
            }
            State::ExtAfterValue => {
                self.count_extension_byte(b)?;
                match b {
                    SP | HTAB => Ok(()),
                    b';' => {
                        self.state = State::Ext;
                        Ok(())
                    }
                    CR => {
                        self.state = State::SizeLf;
                        Ok(())
                    }
                    _ => Err(H1Error::InvalidChunkExtension),
                }
            }
            State::SizeLf => {
                if b != LF {
                    return Err(H1Error::BareCr);
                }
                if self.size == 0 {
                    self.state = State::TrailerStart;
                    self.trailer_bytes = 0;
                    self.trailer_fields = 0;
                } else {
                    self.remaining = self.size;
                    self.state = State::Data;
                }
                Ok(())
            }
            // Data is handled in decode, so step is never called in this state.
            State::Data => Ok(()),
            State::DataCr => match b {
                CR => {
                    self.state = State::DataLf;
                    Ok(())
                }
                _ => Err(H1Error::InvalidChunkTerminator),
            },
            State::DataLf => {
                if b != LF {
                    return Err(H1Error::BareCr);
                }
                self.start_size();
                Ok(())
            }
            State::TrailerStart => self.trailer_start(b),
            State::TrailerName => self.trailer_name(b),
            State::TrailerNameBad { whitespace } => match b {
                b':' => Err(if whitespace {
                    H1Error::WhitespaceBeforeColon
                } else {
                    H1Error::InvalidHeaderName
                }),
                CR => Err(H1Error::MissingColon),
                SP | HTAB => {
                    self.state = State::TrailerNameBad { whitespace: true };
                    Ok(())
                }
                _ => Ok(()),
            },
            State::TrailerValue => match b {
                CR => {
                    self.state = State::TrailerLf;
                    Ok(())
                }
                _ if is_field_value_byte(b) => {
                    self.value_len += 1;
                    if self.value_len > self.limits.max_header_value_len {
                        return Err(H1Error::HeaderValueTooLong);
                    }
                    Ok(())
                }
                _ => Err(H1Error::InvalidHeaderValue),
            },
            State::TrailerLf => {
                if b != LF {
                    return Err(H1Error::BareCr);
                }
                self.state = State::TrailerStart;
                Ok(())
            }
            State::TrailerEndLf => {
                if b != LF {
                    return Err(H1Error::BareCr);
                }
                self.state = State::Done;
                Ok(())
            }
            State::Done => Ok(()),
        }
    }

    /// Handles one hex digit or the byte that ends the size digits.
    fn size_digit(&mut self, b: u8) -> Result<(), H1Error> {
        if let Some(value) = hex_value(b) {
            if self.digits >= 16 || self.size > (u64::MAX >> 4) {
                return Err(H1Error::ChunkSizeTooLarge);
            }
            self.size = (self.size << 4) | u64::from(value);
            // Sizes are kept within i64: backends that parse into a signed 64-bit (or
            // narrower) integer would read anything larger differently (smuggling).
            if self.size > i64::MAX as u64 {
                return Err(H1Error::ChunkSizeTooLarge);
            }
            self.digits += 1;
            return Ok(());
        }
        if self.digits == 0 {
            return Err(H1Error::InvalidChunkSize);
        }
        match b {
            SP | HTAB => {
                self.state = State::SizeWs;
                self.count_extension_byte(b)
            }
            b';' => {
                self.state = State::Ext;
                self.count_extension_byte(b)
            }
            CR => {
                self.state = State::SizeLf;
                Ok(())
            }
            _ => Err(H1Error::InvalidChunkSize),
        }
    }

    /// Counts one byte of the size line after the digits, enforcing the 4096-byte cap.
    /// The CR that ends the line is not counted.
    fn count_extension_byte(&mut self, b: u8) -> Result<(), H1Error> {
        if b == CR {
            return Ok(());
        }
        self.extension_bytes += 1;
        if self.extension_bytes > MAX_EXTENSION_BYTES {
            return Err(H1Error::ChunkExtensionTooLong);
        }
        Ok(())
    }

    /// Resets the per-chunk size state, ready for the next chunk-size line.
    fn start_size(&mut self) {
        self.state = State::Size;
        self.size = 0;
        self.digits = 0;
        self.extension_bytes = 0;
    }

    fn trailer_start(&mut self, b: u8) -> Result<(), H1Error> {
        match b {
            CR => {
                self.state = State::TrailerEndLf;
                Ok(())
            }
            SP | HTAB => Err(H1Error::ObsFold),
            b':' => Err(H1Error::EmptyHeaderName),
            _ if is_tchar(b) => {
                self.trailer_fields += 1;
                if self.trailer_fields > self.limits.max_headers {
                    return Err(H1Error::TooManyHeaders);
                }
                self.name_len = 1;
                if self.name_len > self.limits.max_header_name_len {
                    return Err(H1Error::HeaderNameTooLong);
                }
                self.state = State::TrailerName;
                Ok(())
            }
            _ => Err(H1Error::InvalidHeaderName),
        }
    }

    fn trailer_name(&mut self, b: u8) -> Result<(), H1Error> {
        match b {
            _ if is_tchar(b) => {
                self.name_len += 1;
                if self.name_len > self.limits.max_header_name_len {
                    return Err(H1Error::HeaderNameTooLong);
                }
                Ok(())
            }
            b':' => {
                self.value_len = 0;
                self.state = State::TrailerValue;
                Ok(())
            }
            SP | HTAB => {
                self.state = State::TrailerNameBad { whitespace: true };
                Ok(())
            }
            CR => Err(H1Error::MissingColon),
            _ => {
                self.state = State::TrailerNameBad { whitespace: false };
                Ok(())
            }
        }
    }
}

impl Default for ChunkedDecoder {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
