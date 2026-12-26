//! Sans-IO HTTP/2 building blocks (RFC 9113, RFC 7541): frame codec, HPACK and
//! pseudo-header validation. No connection or stream state machine lives here;
//! see `docs/learn/05-http2.md` for the design notes and the requirements that
//! the connection layer has to satisfy.
#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod by_stream;
pub mod error;
mod fields;
pub mod frame;
pub mod headers;
pub mod hpack;
pub mod preface;
pub mod window;

pub use by_stream::{ByStream, StreamHasher};
pub use error::{ErrorCode, ErrorKind, H2Error, StreamId};
pub use fields::Fields;
