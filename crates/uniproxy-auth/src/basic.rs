//! `Authorization: Basic` parsing (RFC 7617).

use std::fmt;

use crate::b64::{DecodeError, decode_strict};

/// Why an `Authorization` value was not usable Basic credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BasicAuthError {
    /// The value does not use the Basic scheme (another scheme, or nothing at all).
    NotBasic,
    /// Basic, but the token is not canonical base64, has no colon, or has an empty user-id.
    Malformed,
    /// The encoded or decoded credentials exceed the 4 KiB bound.
    TooLong,
}

impl fmt::Display for BasicAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotBasic => "not a Basic authorization",
            Self::Malformed => "malformed Basic credentials",
            Self::TooLong => "Basic credentials exceed 4 KiB",
        })
    }
}

impl std::error::Error for BasicAuthError {}

/// Decoded `user-id:password`. The password is raw bytes and need not be UTF-8.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    user: Vec<u8>,
    password: Vec<u8>,
}

impl Credentials {
    /// The user-id, which never contains `:`.
    pub fn user(&self) -> &[u8] {
        &self.user
    }

    /// The password. It may contain `:`.
    pub fn password(&self) -> &[u8] {
        &self.password
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the password.
        f.debug_struct("Credentials")
            .field("user", &String::from_utf8_lossy(&self.user))
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Parses the value of an `Authorization` header.
///
/// The scheme is matched case-insensitively. One or more SP separate it from the token. Leading
/// and trailing SP/HTAB are trimmed. Everything else must be exact: the token is strict base64,
/// the split is at the first `:`, and the user-id is not empty.
pub fn parse_basic(header: &[u8]) -> Result<Credentials, BasicAuthError> {
    let header = trim_ows(header);
    if header.len() < 5 || !header[..5].eq_ignore_ascii_case(b"basic") {
        return Err(BasicAuthError::NotBasic);
    }
    let rest = &header[5..];
    match rest.first() {
        None => return Err(BasicAuthError::Malformed),
        Some(b' ') => {}
        Some(_) => return Err(BasicAuthError::NotBasic),
    }
    let token = &rest[rest.iter().take_while(|&&b| b == b' ').count()..];
    if token.is_empty() {
        return Err(BasicAuthError::Malformed);
    }
    let decoded = decode_strict(token).map_err(|e| match e {
        DecodeError::Malformed => BasicAuthError::Malformed,
        DecodeError::TooLong => BasicAuthError::TooLong,
    })?;
    if decoded.contains(&0) {
        return Err(BasicAuthError::Malformed);
    }
    let colon = decoded
        .iter()
        .position(|&b| b == b':')
        .ok_or(BasicAuthError::Malformed)?;
    if colon == 0 {
        return Err(BasicAuthError::Malformed);
    }
    let mut user = decoded;
    let password = user.split_off(colon + 1);
    user.pop();
    Ok(Credentials { user, password })
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if *first == b' ' || *first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = s {
        if *last == b' ' || *last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}
