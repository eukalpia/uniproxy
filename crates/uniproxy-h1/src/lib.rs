//! Sans-IO HTTP/1.1 parser for UniProxy.
//!
//! The crate parses bytes that the caller already holds. It does no I/O and
//! no async, has no runtime dependencies, and allocates nothing. Parsed
//! values borrow from the input buffer.
//!
//! The parser is strict on purpose. Request smuggling happens when two HTTP
//! implementations read the same bytes differently, so every ambiguous
//! construct is rejected rather than guessed at. See `docs/learn/03-http1.md`
//! for the CVEs and smuggling classes behind each rule.
//!
//! Typical use:
//!
//! 1. [`parse_request`] or [`parse_response`] on the bytes received so far.
//!    On [`Status::Partial`], read more and try again.
//! 2. [`request_body`] or [`response_body`] to learn how the body is framed.
//! 3. For [`BodyKind::Chunked`], feed the body to a [`ChunkedDecoder`].

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]
#![deny(missing_docs)]

mod body;
mod chunked;
mod error;
mod head;
mod headers;
mod lex;
mod limits;
mod request;
mod response;
mod types;

pub use body::{request_body, response_body};
pub use chunked::{ChunkedDecoder, Decoded};
pub use error::H1Error;
pub use headers::{ConnFlags, connection_tokens, expects_continue, is_forbidden_trailer, is_hop_by_hop};
pub use limits::Limits;
pub use request::{check_host, check_request_line, parse_request};
pub use response::parse_response;
pub use types::{BodyKind, Header, Method, Request, Response, Status, Version};
