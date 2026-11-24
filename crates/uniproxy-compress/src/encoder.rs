//! Streaming encoder: bytes in, compressed bytes out, nothing retained beyond the codec's
//! own fixed-size state.

use std::fmt;
use std::io::{self, Write};

use brotli::CompressorWriter;
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};

use crate::Algo;

/// Brotli window: `1 << BROTLI_LGWIN` bytes (256 KiB). The RFC maximum is 16 MiB. A
/// per-response proxy gains little from a larger window and pays for it in memory.
const BROTLI_LGWIN: u32 = 18;
/// Brotli's internal input buffer, which is separate from its window.
const BROTLI_BUFFER: usize = 4096;
/// Input is fed to the codec in slices of this size, and the output is drained after each
/// slice. That keeps the sink bounded even when a caller hands over a large input at once.
const SLICE: usize = 16 * 1024;

#[derive(Debug)]
pub enum EncodeError {
    /// `encode` or `flush` was called after `finish`.
    Finished,
    Io(io::Error),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncodeError::Finished => f.write_str("encoder already finished"),
            EncodeError::Io(e) => write!(f, "encoder I/O: {e}"),
        }
    }
}

impl std::error::Error for EncodeError {}

impl From<io::Error> for EncodeError {
    fn from(e: io::Error) -> Self {
        EncodeError::Io(e)
    }
}

/// The codec behind an `Encoder`. Each one writes into an in-memory `Vec` that `Encoder`
/// drains after every write, so the `Vec` is only ever a small staging area.
enum Codec {
    Gzip(GzEncoder<Vec<u8>>),
    Deflate(ZlibEncoder<Vec<u8>>),
    Brotli(Box<CompressorWriter<Vec<u8>>>),
}

impl Codec {
    fn new(algo: Algo, level: u32) -> Codec {
        match algo {
            Algo::Gzip => Codec::Gzip(GzEncoder::new(Vec::new(), Compression::new(level))),
            Algo::Deflate => Codec::Deflate(ZlibEncoder::new(Vec::new(), Compression::new(level))),
            Algo::Brotli => Codec::Brotli(Box::new(CompressorWriter::new(
                Vec::new(),
                BROTLI_BUFFER,
                level,
                BROTLI_LGWIN,
            ))),
        }
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Codec::Gzip(c) => c.write_all(data),
            Codec::Deflate(c) => c.write_all(data),
            Codec::Brotli(c) => c.write_all(data),
        }
    }

    /// Emits everything the codec can emit now without ending the stream.
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Codec::Gzip(c) => c.flush(),
            Codec::Deflate(c) => c.flush(),
            Codec::Brotli(c) => c.flush(),
        }
    }

    fn staging(&mut self) -> &mut Vec<u8> {
        match self {
            Codec::Gzip(c) => c.get_mut(),
            Codec::Deflate(c) => c.get_mut(),
            Codec::Brotli(c) => c.get_mut(),
        }
    }

    /// Writes the trailer and returns what is left in the staging buffer.
    fn finish(self) -> io::Result<Vec<u8>> {
        match self {
            Codec::Gzip(c) => c.finish(),
            Codec::Deflate(c) => c.finish(),
            Codec::Brotli(c) => Ok((*c).into_inner()),
        }
    }
}

/// Compresses a response body incrementally.
///
/// Usage: `encode` for each piece of the body, `flush` when the output must go out now
/// (a server-sent event, an interactive chunk), then `finish` once. Each call appends to
/// `out`. A call may append nothing: the gzip header and the first block are emitted only
/// once there is enough data.
///
/// Memory is fixed per encoder and does not depend on how much is encoded. See the crate
/// docs for the numbers.
pub struct Encoder {
    algo: Algo,
    /// `None` once finished.
    codec: Option<Codec>,
}

impl Encoder {
    /// Creates an encoder. `level` is clamped to `algo.level_range()`.
    pub fn new(algo: Algo, level: u32) -> Encoder {
        let level = algo.clamp_level(level);
        Encoder {
            algo,
            codec: Some(Codec::new(algo, level)),
        }
    }

    pub fn algo(&self) -> Algo {
        self.algo
    }

    /// Compresses `input` and appends whatever output is ready.
    pub fn encode(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let codec = self.codec.as_mut().ok_or(EncodeError::Finished)?;
        for slice in input.chunks(SLICE) {
            codec.write_all(slice)?;
            out.append(codec.staging());
        }
        Ok(())
    }

    /// Emits all pending output. The stream stays open. Costs a few bytes and ends the
    /// current DEFLATE block or Brotli meta-block, so don't call it per byte.
    pub fn flush(&mut self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let codec = self.codec.as_mut().ok_or(EncodeError::Finished)?;
        codec.flush()?;
        out.append(codec.staging());
        Ok(())
    }

    /// Ends the stream and appends the trailer. Calling it again adds nothing.
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let Some(codec) = self.codec.take() else {
            return Ok(());
        };
        let mut tail = codec.finish()?;
        out.append(&mut tail);
        Ok(())
    }
}
