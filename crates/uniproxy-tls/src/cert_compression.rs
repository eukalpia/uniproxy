//! Certificates go to the client compressed if it can open them (RFC 8879, TLS 1.3): a chain is the
//! largest part of a handshake, and a third of it is saved. Each chain is compressed once for a
//! listener. Those of clients are not taken compressed: that would be work for whoever asks.

use std::io::Write;
use std::sync::Arc;

use rustls::CertificateCompressionAlgorithm;
use rustls::compress::{CertCompressor, CompressionCache, CompressionFailed, CompressionLevel};

/// The chains that a listener keeps compressed, at most.
const KEPT: usize = 1024;

/// Enough for a chain, whatever its length: a level above takes ten times as long for one byte in a
/// hundred, and the handshake waits.
const BROTLI_QUALITY: u32 = 5;
/// No chain is longer than the window of 64 KiB.
const BROTLI_WINDOW: u32 = 16;

#[derive(Debug)]
struct Brotli;

impl CertCompressor for Brotli {
    fn compress(&self, input: Vec<u8>, _: CompressionLevel) -> Result<Vec<u8>, CompressionFailed> {
        let mut out = brotli::CompressorWriter::new(Vec::with_capacity(input.len()), 4096, BROTLI_QUALITY, BROTLI_WINDOW);
        out.write_all(&input).map_err(|_| CompressionFailed)?;
        Ok(out.into_inner())
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }
}

#[derive(Debug)]
struct Zlib;

impl CertCompressor for Zlib {
    fn compress(&self, input: Vec<u8>, _: CompressionLevel) -> Result<Vec<u8>, CompressionFailed> {
        let mut out = flate2::write::ZlibEncoder::new(Vec::with_capacity(input.len()), flate2::Compression::default());
        out.write_all(&input).and_then(|()| out.finish()).map_err(|_| CompressionFailed)
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zlib
    }
}

/// Lets `cfg` compress its certificates, or not.
pub(crate) fn set(cfg: &mut rustls::ServerConfig, on: bool) {
    // (The first one that the client knows is taken. Browsers know at least one.)
    cfg.cert_compressors = if on { vec![&Brotli, &Zlib] } else { Vec::new() };
    cfg.cert_compression_cache = Arc::new(CompressionCache::new(if on { KEPT } else { 0 }));
    cfg.cert_decompressors = Vec::new();
}
