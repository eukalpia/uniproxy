//! Shared outcome and bounds-checked reader for the wire parsers (`tls`, `rdp`).
//!
//! Parsers here work on a prefix of the bytes a client has sent so far. Their answer is one of
//! three things: the frame is complete, more bytes may complete it, or the bytes are not this
//! kind of frame. The rule that keeps the answers consistent is that a read which runs past the
//! end of the bytes reports [`Parse::Partial`] at the top level, and [`Parse::Invalid`] inside a
//! frame whose length is already known and fully present. So a prefix never reports `Invalid`
//! unless the whole input does too.

/// What a parser made of a byte prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parse<T> {
    /// The frame is complete; the value is its content.
    Complete(T),
    /// The bytes so far are a valid start of this kind of frame. More bytes may complete it.
    Partial,
    /// The bytes are not this kind of frame, and no extension of them would be.
    Invalid,
}

/// Why a step failed: the bytes ran out, or they are wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    Partial,
    Invalid,
}

pub(crate) type Step<T> = Result<T, Stop>;

/// A bounds-checked cursor. Reads that run past the end fail with `short`, which is
/// [`Stop::Partial`] for a stream and [`Stop::Invalid`] for a frame that is already complete.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    short: Stop,
}

impl<'a> Reader<'a> {
    pub(crate) fn stream(buf: &'a [u8]) -> Self {
        Reader {
            buf,
            pos: 0,
            short: Stop::Partial,
        }
    }

    pub(crate) fn frame(buf: &'a [u8]) -> Self {
        Reader {
            buf,
            pos: 0,
            short: Stop::Invalid,
        }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub(crate) fn take(&mut self, n: usize) -> Step<&'a [u8]> {
        if self.remaining() < n {
            return Err(self.short);
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Step<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Step<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub(crate) fn u24(&mut self) -> Step<usize> {
        let b = self.take(3)?;
        Ok((usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2]))
    }
}

/// Maps a step result onto the public outcome.
pub(crate) fn outcome<T>(r: Step<T>) -> Parse<T> {
    match r {
        Ok(v) => Parse::Complete(v),
        Err(Stop::Partial) => Parse::Partial,
        Err(Stop::Invalid) => Parse::Invalid,
    }
}
