//! Sans-IO HTTP response compression for UniProxy.
//!
//! The crate does three things and touches no sockets:
//!
//! 1. [`negotiate`] decides whether a response is compressed, and with which [`Algo`], from
//!    the request and response header blocks and a [`Policy`]. The rules follow HAProxy's
//!    `flt_http_comp.c` and RFC 9110 12.5.3.
//! 2. [`response_header_edits`] lists the header changes a compressed response needs:
//!    `Content-Encoding`, no `Content-Length`, chunked framing, a weak ETag, `Vary`.
//! 3. [`Encoder`] compresses the body incrementally. Its output can be forwarded chunk by
//!    chunk, and [`Encoder::flush`] releases pending output for streams that need it.
//!
//! The caller owns the connection. It reads the headers, calls [`negotiate`], applies the
//! edits, and feeds body bytes through [`Encoder::encode`] and [`Encoder::finish`].
//!
//! # Example
//!
//! ```
//! use uniproxy_compress::{
//!     Algo, Encoder, Header, Policy, RequestHead, ResponseHead, negotiate,
//!     response_header_edits,
//! };
//!
//! let req_headers = [Header::new(b"Accept-Encoding", b"gzip, br")];
//! let resp_headers = [
//!     Header::new(b"Content-Type", b"application/json"),
//!     Header::new(b"Content-Length", b"4096"),
//! ];
//! let algo = negotiate(
//!     &Policy::default(),
//!     &RequestHead { head: false, http11: true, headers: &req_headers },
//!     &ResponseHead { status: 200, http11: true, headers: &resp_headers },
//! );
//! assert_eq!(algo, Some(Algo::Brotli));
//!
//! let algo = algo.unwrap();
//! let _edits = response_header_edits(algo, &resp_headers);
//! let mut enc = Encoder::new(algo, algo.default_level());
//! let mut wire = Vec::new();
//! enc.encode(b"{\"ok\":true}", &mut wire).unwrap();
//! enc.finish(&mut wire).unwrap();
//! assert!(!wire.is_empty());
//! ```
//!
//! # What is not compressed, and why
//!
//! * **Server-sent events** (`text/event-stream`) are refused by default. Each event must
//!   reach the client as soon as it is written. A compressor holds back data until a block
//!   fills, and flushing after every event costs both ratio and CPU. Set
//!   [`Policy::compress_event_stream`] to override.
//! * **Images, video, audio and already-compressed archives or fonts** are never compressed,
//!   even when the policy lists them. Recompressing them wastes CPU and saves nothing.
//! * **Responses with `Cache-Control: no-transform`** are left alone. The origin asked
//!   for the bytes to stay as they are.
//!
//! # Decompression is out of scope
//!
//! This crate only encodes. Request bodies that a client sent compressed are not inflated
//! here. Decompression has its own risks, especially decompression bombs (a few KiB that
//! expand to gigabytes), and it needs its own output limits. It belongs in a separate
//! module with those limits.
//!
//! # BREACH
//!
//! Compressing a response that mixes a secret (a CSRF token, a session value) with input the
//! attacker controls (a reflected query parameter) can leak the secret. The compressed length
//! shrinks when the guessed bytes match the secret, and an attacker who can make the victim's
//! browser send requests can read it out. This is BREACH (CVE-2013-3587). The crate cannot
//! tell whether a body reflects secrets. The mitigation is a route policy: do not compress
//! those responses (for example by a `Content-Type` or path rule that is outside this
//! crate's default list), or put the secret in a response header, which is not compressed
//! with the body. See `docs/learn/18-compression.md`.
//!
//! # Memory
//!
//! Every [`Encoder`] has a fixed footprint, independent of body size. Approximate figures
//! from the codec sources, not measured RSS:
//!
//! | Algorithm | Fixed state | Notes |
//! |-----------|-------------|-------|
//! | gzip, deflate | about 260 KiB | miniz_oxide: 64 KiB LZ codes, 32 KiB dictionary, 2 x 64 KiB hash and chain tables; plus a 32 KiB flate2 staging buffer |
//! | brotli | about 256 KiB window, plus the quality 4-5 hash tables | `lgwin = 18`; the RFC maximum is 16 MiB (`lgwin = 24`) |
//!
//! `encode` drains the staging buffer every 16 KiB of input, so the output buffer the caller
//! sees grows with the output it asked for, not with a hidden copy of the body.
//! The caller's own `Vec` is the only other allocation, and it is the caller's to bound.
//!
//! # Concurrency
//!
//! Plain data. [`Policy`] is `Clone` and can be shared. An [`Encoder`] is used by one
//! response at a time and is `Send`.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod algo;
mod decoder;
mod encoder;
mod headers;
mod negotiate;
mod opening;
mod policy;

pub use algo::Algo;
pub use decoder::{DecodeError, Decoded, Decoder, STEP};
pub use encoder::{EncodeError, Encoder};
pub use headers::{HeaderEdit, response_header_edits};
pub use negotiate::{Header, RequestHead, ResponseHead, is_eligible, negotiate, should_strip_accept_encoding};
pub use opening::{Opening, Verdict, tells_of_the_coding};
pub use policy::Policy;
