//! Serving files from disk, without touching the disk: which file a request path names, the
//! content type, the validators, the conditions, ranges, the choice of a precompressed variant
//! and the directory listing. Nothing here opens a file or writes to a socket.
//!
//! The caller does the I/O. It calls [`name`] on the path, looks the file up beneath the root,
//! fills a [`Found`] from its metadata and writes what [`answer`] says. The same inputs always
//! give the same output.
//!
//! The rules follow RFC 9110 (sections 8.8, 12.5.3, 13 and 14) and the design in
//! `docs/superpowers/specs/2026-12-25-web-server-design.md`.

#![forbid(unsafe_code)]

mod answer;
mod coding;
mod conditions;
mod fields;
mod listing;
mod mime;
mod multipart;
mod name;
mod ranges;
mod validator;

pub use answer::{Answer, Asked, Content, Found, Part, answer};
pub use coding::{Coding, Codings, accepted};
pub use listing::{Entry, listing};
pub use mime::content_type;
pub use name::{Named, Options, may_link_to, name};
pub use ranges::{Wanted, wanted};
