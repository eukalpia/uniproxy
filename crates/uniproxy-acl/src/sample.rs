//! Typed sample values (HAProxy section 7.3).

use std::borrow::Cow;
use std::net::IpAddr;

/// One sample. Strings and binaries borrow from the request when they can.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sample<'a> {
    Bool(bool),
    /// HAProxy integers are signed 64-bit.
    Int(i64),
    Ip(IpAddr),
    Str(Cow<'a, [u8]>),
    Bin(Cow<'a, [u8]>),
}

/// Sample type names as HAProxy uses them in errors and `-m` compatibility rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Bool,
    Int,
    Ip,
    Str,
    Bin,
}

impl Sample<'_> {
    pub fn kind(&self) -> Kind {
        match self {
            Sample::Bool(_) => Kind::Bool,
            Sample::Int(_) => Kind::Int,
            Sample::Ip(_) => Kind::Ip,
            Sample::Str(_) => Kind::Str,
            Sample::Bin(_) => Kind::Bin,
        }
    }

    /// An owned copy that no longer borrows the request.
    pub fn into_owned(self) -> Sample<'static> {
        match self {
            Sample::Bool(b) => Sample::Bool(b),
            Sample::Int(i) => Sample::Int(i),
            Sample::Ip(ip) => Sample::Ip(ip),
            Sample::Str(s) => Sample::Str(Cow::Owned(s.into_owned())),
            Sample::Bin(b) => Sample::Bin(Cow::Owned(b.into_owned())),
        }
    }

    /// Bytes view of a string or binary sample.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Sample::Str(s) | Sample::Bin(s) => Some(s),
            _ => None,
        }
    }
}

/// A fetch or converter argument, already parsed at config load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    Int(i64),
    Str(String),
    /// `ipv4/mask` or `ipv6/len`.
    Net(IpAddr, u8),
}
