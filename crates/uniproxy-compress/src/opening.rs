//! Whether a body that comes compressed is opened, and whether a request is compressed.

use crate::negotiate::{Header, contains_ci, values};
use crate::policy::trim_ows;
use crate::{Algo, Policy};

/// Which bodies of one direction are opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opening {
    pub algorithms: Vec<Algo>,
    /// Nothing may pass that is compressed in another way.
    pub always: bool,
    /// So many times as large as what came may a body become.
    pub ratio: Option<u32>,
}

/// What becomes of a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It goes on as it is.
    Leave,
    Open(Algo),
    /// It would have to be opened and cannot be.
    Refuse,
}

impl Opening {
    /// `headers`: those of the message that has the body.
    ///
    /// A body with several codings, one on top of the other, is none that can be opened here. (HAProxy opens
    /// the first that it knows and says that nothing is left.)
    pub fn of(&self, headers: &[Header<'_>]) -> Verdict {
        let codings = values(headers, b"content-encoding").flat_map(|v| v.split(|&b| b == b',')).map(trim_ows);
        let mut codings = codings.filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case(b"identity"));
        let (Some(first), more) = (codings.next(), codings.next()) else { return Verdict::Leave };
        let algo = self.algorithms.iter().find(|a| more.is_none() && a.matches_coding(first));
        match algo {
            Some(_) if !self.always && forbids_changes(headers) => Verdict::Leave,
            Some(algo) => Verdict::Open(*algo),
            None if self.always => Verdict::Refuse,
            None => Verdict::Leave,
        }
    }
}

impl Policy {
    /// The algorithm for a request with these headers and a body of `length`, if it is to be compressed for
    /// its server.
    pub fn for_request(&self, headers: &[Header<'_>], length: Option<u64>) -> Option<Algo> {
        let algo = self.requests?;
        let mut types = values(headers, b"content-type");
        let fits = matches!((types.next(), types.next()), (Some(only), None) if self.content_type_allowed(only));
        let plain = values(headers, b"content-encoding").next().is_none() && !forbids_changes(headers);
        (fits && plain && length.is_none_or(|n| n > 0 && n >= self.min_size)).then_some(algo)
    }
}

fn forbids_changes(headers: &[Header<'_>]) -> bool {
    values(headers, b"cache-control").any(|v| contains_ci(v, b"no-transform"))
}

/// Whether the field tells something of the bytes of a body that is not true any more when it gets another
/// coding: its length, its checksums, and the coding itself.
pub fn tells_of_the_coding(name: &[u8]) -> bool {
    const FIELDS: [&[u8]; 6] = [b"content-encoding", b"content-length", b"content-md5", b"content-digest", b"repr-digest", b"digest"];
    FIELDS.iter().any(|f| name.eq_ignore_ascii_case(f))
}
