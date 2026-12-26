//! A TXT lookup without IO: the query datagram, and the values in the reply. The caller sends the
//! datagram to a nameserver and gives back what arrives. Used by the ACME dns-01 check.
//!
//! A reply is network input. Its records are read with the bounds of [`crate::wire`]; here the
//! values are bounded too: at most [`MAX_RECORDS`] records, each value at most [`MAX_VALUE`] bytes.

use crate::name::Name;
use crate::validate::end_of_chain;
use crate::wire::{self, CLASS_IN, Message, RData, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_TXT};

/// Most TXT records of one answer that are kept.
pub const MAX_RECORDS: usize = 64;
/// Longest value kept for one record (its character strings, joined).
pub const MAX_VALUE: usize = 4096;
/// The largest answer that a datagram may bring: one that no network has to cut into pieces.
const PAYLOAD: u16 = 1232;

/// Why a reply gives no values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxtError {
    /// The bytes are not a DNS message, a record in it is malformed, or its aliases lead nowhere.
    Malformed,
    /// It is no reply to this query: its id, its kind or its question differ.
    Mismatch,
    /// The reply is truncated (TC): the values may be incomplete, so the caller asks again over TCP.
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

    /// The query as a datagram, with recursion desired. Over TCP it is the same, with its length before it.
    pub fn datagram(&self) -> Vec<u8> {
        wire::encode_query(self.id, &self.name, TYPE_TXT, PAYLOAD)
    }

    /// The values of the TXT records in `reply` of the name, or of the one that it is an alias of
    /// (CNAME): each record's strings joined. An answer with no TXT record is `Ok` with no values.
    pub fn answer(&self, reply: &[u8]) -> Result<Vec<Vec<u8>>, TxtError> {
        // (One that was cut may end within a record, so those are read after this.)
        let (header, questions) = Message::decode_questions(reply).map_err(|_| TxtError::Malformed)?;
        let question_ok = matches!(&questions[..], [q] if q.qtype == TYPE_TXT && q.qclass == CLASS_IN && is_same(&q.name, &self.name));
        if header.id != self.id || !header.response || header.opcode != 0 || !question_ok {
            return Err(TxtError::Mismatch);
        }
        if header.truncated {
            return Err(TxtError::Truncated);
        }
        let m = Message::decode(reply).map_err(|_| TxtError::Malformed)?;
        match m.header.rcode {
            RCODE_NOERROR => {}
            RCODE_NXDOMAIN => return Err(TxtError::NoSuchName),
            other => return Err(TxtError::Server(other)),
        }
        let owner = end_of_chain(&m, &questions[0].name).map_err(|_| TxtError::Malformed)?;
        Ok(values(&m, &owner))
    }
}

fn is_same(a: &Name, b: &Name) -> bool {
    a.as_wire().eq_ignore_ascii_case(b.as_wire())
}

/// The joined strings of every TXT record of `owner`, in the order of the answer.
fn values(m: &Message, owner: &Name) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for r in &m.answers {
        let RData::Txt(strings) = &r.data else { continue };
        if r.rtype != TYPE_TXT || r.class != CLASS_IN || !is_same(&r.name, owner) {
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
