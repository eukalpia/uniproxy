//! A TXT lookup without IO: the query datagram, and the values in the reply. The caller sends the
//! datagram to a nameserver and gives back what arrives. Used by the ACME dns-01 check.
//!
//! A reply is network input. Its records are read with the bounds of [`crate::wire`]; here the
//! values are bounded too: at most [`MAX_RECORDS`] records, each value at most [`MAX_VALUE`] bytes.

use crate::name::Name;
use crate::wire::{self, Message, RData, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_TXT};

/// Most TXT records of one answer that are kept.
pub const MAX_RECORDS: usize = 64;
/// Longest value kept for one record (its character strings, joined).
pub const MAX_VALUE: usize = 4096;

/// Why a reply gives no values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxtError {
    /// The bytes are not a DNS message, or a record in it is malformed.
    Malformed,
    /// The reply is for another query: id, response bit, or question differ.
    Mismatch,
    /// The reply is truncated (TC): the values may be incomplete, so the caller asks again.
    Truncated,
    /// The name does not exist.
    NoSuchName,
    /// Another error code from the server (SERVFAIL, REFUSED, ...).
    Server(u8),
}

/// One TXT query for `name`, with a transaction id the caller chose.
#[derive(Debug, Clone)]
pub struct TxtQuery {
    name: Name,
    id: u16,
}

impl TxtQuery {
    /// A query for `name`; `id` must be the one the reply carries.
    pub fn new(name: Name, id: u16) -> TxtQuery {
        TxtQuery { name, id }
    }

    /// The query as a datagram, with recursion desired and a 512-byte payload size.
    pub fn datagram(&self) -> Vec<u8> {
        wire::encode_query(self.id, &self.name, TYPE_TXT, 512)
    }

    /// The values of the TXT records of the name in `reply`: each record's strings joined. An answer
    /// with no TXT record is `Ok` with no values.
    pub fn answer(&self, reply: &[u8]) -> Result<Vec<Vec<u8>>, TxtError> {
        let m = Message::decode(reply).map_err(|_| TxtError::Malformed)?;
        if m.header.id != self.id || !m.header.response {
            return Err(TxtError::Mismatch);
        }
        let asked = self.name.as_wire().to_ascii_lowercase();
        let question_ok = m.questions.len() == 1
            && m.questions[0].qtype == TYPE_TXT
            && m.questions[0].name.as_wire().to_ascii_lowercase() == asked;
        if !question_ok {
            return Err(TxtError::Mismatch);
        }
        if m.header.truncated {
            return Err(TxtError::Truncated);
        }
        match m.header.rcode {
            RCODE_NOERROR => {}
            RCODE_NXDOMAIN => return Err(TxtError::NoSuchName),
            other => return Err(TxtError::Server(other)),
        }
        Ok(values(&m))
    }
}

/// The joined strings of every TXT record of the name, in the order of the answer.
fn values(m: &Message) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for r in &m.answers {
        let RData::Txt(strings) = &r.data else { continue };
        if r.rtype != TYPE_TXT || !r.name.as_wire().eq_ignore_ascii_case(m.questions[0].name.as_wire()) {
            continue;
        }
        let value: Vec<u8> = strings.concat();
        if value.len() <= MAX_VALUE {
            out.push(value);
        }
        if out.len() == MAX_RECORDS {
            break;
        }
    }
    out
}
