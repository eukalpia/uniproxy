#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]
//! HAProxy-style `userlist` authentication and HTTP Basic credential checking.
//!
//! The crate covers what HAProxy uses for `http_auth(<userlist>)`, `http_auth_group(<userlist>)`
//! and `http-request auth`:
//!
//! - [`Userlist`]: parses `group` and `user` lines (`password` for hashes, `insecure-password`
//!   for plaintext, `groups` and `users` lists) and checks `Authorization: Basic` headers.
//! - [`parse_basic`]: RFC 7617 parsing with strict base64 (RFC 4648) and a 4 KiB decoded bound.
//! - [`Realm`] and [`www_authenticate`]: the `WWW-Authenticate` challenge with a quoted realm.
//!
//! Password hashes are verified in pure Rust. See `docs/learn/22-auth.md` for the reasons.
//! Rate limiting of failed attempts is not done here; it belongs to stick tables.

mod b64;
mod basic;
mod cache;
mod config;
mod error;
mod hash;
mod realm;
mod userlist;

pub use basic::{BasicAuthError, Credentials, parse_basic};
pub use config::quoted;
pub use error::ConfigError;
pub use realm::{Realm, www_authenticate};
pub use userlist::{Options, Userlist};

/// Whether `digest` is the MD5 of `text`, compared in constant time: for links that were signed for nginx.
/// Nothing new should rely on MD5.
pub fn is_md5_of(text: &[u8], digest: &[u8; 16]) -> bool {
    hash::is_md5_of(text, digest)
}

/// Strict base64 decoder, exposed for fuzz targets.
#[doc(hidden)]
pub fn fuzz_decode_b64(input: &[u8]) -> Option<Vec<u8>> {
    b64::decode_strict(input).ok()
}
