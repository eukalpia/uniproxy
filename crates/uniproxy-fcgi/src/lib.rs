//! Sans-IO FastCGI (responder role) for UniProxy.
//!
//! The crate turns bytes into records and records into bytes. It does no I/O and no async, has
//! no dependencies, and never panics on input from the network. Every size and count is bounded.
//!
//! The proxy's side of one request:
//!
//! 1. [`decode_path`] on the request path, then [`write_params`] appends the PARAMS records: the
//!    client's headers, the CGI variables and the `set-param` values.
//! 2. [`begin_request`] before the parameters, then [`stdin_frames`] over the body and
//!    [`end_stdin`]. The body is never copied: the caller writes the header, the piece of its own
//!    buffer and the padding.
//! 3. [`Decoder`] reads what the application sends back: STDOUT is the CGI head and the body,
//!    which [`parse_cgi_head`] reads; STDERR is for the log; END_REQUEST ends the request.
//!
//! Applications that speak uwsgi or SCGI get the same variables in another wrapping
//! ([`write_gateway`]); what they send back is read by [`parse_app_head`].
//!
//! A connection carries one request at a time, so there is nothing to ask the application about it
//! (GET_VALUES), and a request that nobody waits for any more ends with its connection.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod cgi;
mod decoder;
mod error;
mod gateway;
mod header;
mod params;
mod path;
mod record;
mod stream;
mod writer;

pub use cgi::{CgiHead, Status, parse_app_head, parse_cgi_head};
pub use decoder::{Decoder, EndRequest, Event, Protocol, Step};
pub use error::FcgiError;
pub use gateway::{Gateway, may_be_too_large, write_gateway};
pub use header::{Header, is_token, is_value};
pub use params::{Application, HttpVersion, PathSplit, Request, SERVER_SOFTWARE, param_name, write_params};
pub use path::{check_decoded, decode_path, split_target};
pub use record::{HEADER_LEN, MAX_CONTENT, RecordHeader, RequestId, VERSION};
pub use writer::{FLAG_KEEP_CONN, ROLE_RESPONDER, StdinFrame, begin_request, end_stdin, stdin_frames};
