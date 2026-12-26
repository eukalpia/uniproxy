//! RFC 1035 message codec with RFC 3596 (AAAA), RFC 2782 (SRV) and RFC 6891 (EDNS0 OPT).
//!
//! Encoding writes uncompressed names, which every server accepts. Decoding
//! follows compression pointers, with loop protection (at most 128 jumps,
//! pointers only to earlier bytes, names at most 255 bytes, labels at most 63).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::name::{MAX_NAME_WIRE, Name};

/// Type A (RFC 1035).
pub const TYPE_A: u16 = 1;
/// Type NS (RFC 1035).
pub const TYPE_NS: u16 = 2;
/// Type CNAME (RFC 1035).
pub const TYPE_CNAME: u16 = 5;
/// Type SOA (RFC 1035).
pub const TYPE_SOA: u16 = 6;
/// Type AAAA (RFC 3596).
pub const TYPE_AAAA: u16 = 28;
/// TXT (RFC 1035 section 3.3.14): one or more character strings.
pub const TYPE_TXT: u16 = 16;
/// Most character strings a TXT record is read with. A record with more is kept as raw bytes.
pub const MAX_TXT_STRINGS: usize = 32;
/// Type SRV (RFC 2782).
pub const TYPE_SRV: u16 = 33;
/// Type OPT (RFC 6891).
pub const TYPE_OPT: u16 = 41;
/// Class IN.
pub const CLASS_IN: u16 = 1;
/// RCODE NOERROR.
pub const RCODE_NOERROR: u8 = 0;
/// RCODE SERVFAIL.
pub const RCODE_SERVFAIL: u8 = 2;
/// RCODE NXDOMAIN.
pub const RCODE_NXDOMAIN: u8 = 3;
/// RCODE REFUSED.
pub const RCODE_REFUSED: u8 = 5;
/// The bit of the header that asks a server to look further than its own zones.
const RECURSION_DESIRED: u16 = 0x0100;

/// Most compression pointers followed while decoding one name.
pub const MAX_POINTER_JUMPS: usize = 128;

/// Message header (RFC 1035 section 4.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Transaction id.
    pub id: u16,
    /// QR bit: true for a response.
    pub response: bool,
    /// OPCODE.
    pub opcode: u8,
    /// AA bit.
    pub authoritative: bool,
    /// TC bit.
    pub truncated: bool,
    /// RD bit.
    pub recursion_desired: bool,
    /// RA bit.
    pub recursion_available: bool,
    /// RCODE (low four bits).
    pub rcode: u8,
    /// QDCOUNT.
    pub qdcount: u16,
    /// ANCOUNT.
    pub ancount: u16,
    /// NSCOUNT.
    pub nscount: u16,
    /// ARCOUNT.
    pub arcount: u16,
}

/// A question entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// Queried name.
    pub name: Name,
    /// QTYPE.
    pub qtype: u16,
    /// QCLASS.
    pub qclass: u16,
}

/// Record data for the types this crate understands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    /// A record.
    A(Ipv4Addr),
    /// AAAA record.
    Aaaa(Ipv6Addr),
    /// CNAME record.
    Cname(Name),
    /// NS record: a server of the zone.
    Ns(Name),
    /// SOA record: the first name in it, the primary server of the zone. The rest is not kept.
    Soa(Name),
    /// TXT record: its character strings, in order (at most [`MAX_TXT_STRINGS`]).
    Txt(Vec<Vec<u8>>),
    /// SRV record (RFC 2782).
    Srv {
        /// Priority (ignored by the resolver, kept for completeness).
        priority: u16,
        /// Weight.
        weight: u16,
        /// Port.
        port: u16,
        /// Target host.
        target: Name,
    },
    /// OPT pseudo-record options, raw.
    Opt(Vec<u8>),
    /// Any other type, kept as raw bytes and ignored by the resolver.
    Other(Vec<u8>),
}

/// A resource record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Owner name.
    pub name: Name,
    /// TYPE.
    pub rtype: u16,
    /// CLASS (the payload size for OPT).
    pub class: u16,
    /// TTL.
    pub ttl: u32,
    /// Decoded data.
    pub data: RData,
}

/// A decoded message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Header.
    pub header: Header,
    /// Question section.
    pub questions: Vec<Question>,
    /// Answer section.
    pub answers: Vec<Record>,
    /// Authority section.
    pub authority: Vec<Record>,
    /// Additional section.
    pub additional: Vec<Record>,
}

/// Decoding failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The message ends before a field is complete.
    Truncated,
    /// A compression pointer points forward, at itself, or out of range.
    BadPointer,
    /// More than [`MAX_POINTER_JUMPS`] compression pointers in one name.
    PointerLoop,
    /// A label longer than 63 bytes, or a reserved label type (0x40, 0x80).
    BadLabel,
    /// A name longer than 255 bytes.
    NameTooLong,
    /// RDATA length or content does not match the record type.
    BadRdata,
}

/// Whether `message` is a response to `query`, made by [`encode_query`]: its id and its question.
/// Anything else that arrives where the answer is expected is not worth ending the wait.
pub fn is_reply(query: &[u8], message: &[u8]) -> bool {
    const HEADER: usize = 12;
    let mut name_end = HEADER;
    while let Some(&len) = query.get(name_end).filter(|&&len| len != 0) {
        name_end += 1 + usize::from(len);
    }
    name_end += 1; // the root label
    // Names compare without case (RFC 4343). TYPE and CLASS are numbers: exact bytes.
    let (Some(asked_name), Some(answered_name), Some(asked_tc), Some(answered_tc)) = (
        query.get(HEADER..name_end),
        message.get(HEADER..name_end),
        query.get(name_end..name_end + 4),
        message.get(name_end..name_end + 4),
    ) else {
        return false;
    };
    message[..2] == query[..2]
        // A response (QR) to a standard query (OPCODE 0), with one question.
        && message[2] & 0xf8 == 0x80
        && message[4..6] == [0, 1]
        && answered_name.eq_ignore_ascii_case(asked_name)
        && answered_tc == asked_tc
}

/// Whether a response says that it did not fit into the datagram.
pub fn is_truncated(message: &[u8]) -> bool {
    message.get(2).is_some_and(|flags| flags & 0x02 != 0)
}

/// Encodes a recursive query with one question and an OPT record.
///
/// `udp_payload_size` is announced in the OPT class field (RFC 6891).
pub fn encode_query(id: u16, name: &Name, qtype: u16, udp_payload_size: u16) -> Vec<u8> {
    query(id, RECURSION_DESIRED, name, qtype, udp_payload_size)
}

/// [`encode_query`] for a server of the zone itself: it is asked for what it has, not to look further.
pub fn encode_direct_query(id: u16, name: &Name, qtype: u16, udp_payload_size: u16) -> Vec<u8> {
    query(id, 0, name, qtype, udp_payload_size)
}

fn query(id: u16, flags: u16, name: &Name, qtype: u16, udp_payload_size: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + name.as_wire().len() + 4 + 11);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT (the OPT record)
    out.extend_from_slice(name.as_wire());
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    // OPT (RFC 6891 section 6.1.2): root name, type, payload size as class,
    // extended rcode 0, version 0, flags 0, no options.
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&udp_payload_size.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

impl Message {
    /// Decodes a whole message.
    pub fn decode(buf: &[u8]) -> Result<Message, DecodeError> {
        let mut r = Reader { buf, pos: 0 };
        let header = r.header()?;
        let mut questions = Vec::new();
        for _ in 0..header.qdcount {
            questions.push(r.question()?);
        }
        let mut answers = Vec::new();
        for _ in 0..header.ancount {
            answers.push(r.record()?);
        }
        let mut authority = Vec::new();
        for _ in 0..header.nscount {
            authority.push(r.record()?);
        }
        let mut additional = Vec::new();
        for _ in 0..header.arcount {
            additional.push(r.record()?);
        }
        Ok(Message {
            header,
            questions,
            answers,
            authority,
            additional,
        })
    }

    /// The last additional record of a message and where it begins: a signature (TSIG) is there, and is of
    /// all that is before it.
    pub fn decode_last_additional(buf: &[u8]) -> Result<Option<(usize, Record)>, DecodeError> {
        let mut r = Reader { buf, pos: 0 };
        let header = r.header()?;
        for _ in 0..header.qdcount {
            r.question()?;
        }
        for _ in 0..u32::from(header.ancount) + u32::from(header.nscount) {
            r.record()?;
        }
        let mut last = None;
        for _ in 0..header.arcount {
            let at = r.pos;
            last = Some((at, r.record()?));
        }
        // What comes after it is of no signature.
        Ok(last.filter(|_| r.pos == buf.len()))
    }

    /// Decodes the header and the question section only.
    ///
    /// The resolver checks id and question before it reads the rest, so a
    /// spoofed or truncated reply never reaches record parsing.
    pub fn decode_questions(buf: &[u8]) -> Result<(Header, Vec<Question>), DecodeError> {
        let mut r = Reader { buf, pos: 0 };
        let header = r.header()?;
        let mut questions = Vec::new();
        for _ in 0..header.qdcount {
            questions.push(r.question()?);
        }
        Ok((header, questions))
    }
}

/// Cursor over a whole message. Names and RDATA may point anywhere in `buf`.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn bytes(&mut self, n: usize) -> Result<&[u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        let slice = self.buf.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn header(&mut self) -> Result<Header, DecodeError> {
        let id = self.u16()?;
        let flags = self.u16()?;
        Ok(Header {
            id,
            response: flags & 0x8000 != 0,
            opcode: ((flags >> 11) & 0xf) as u8,
            authoritative: flags & 0x0400 != 0,
            truncated: flags & 0x0200 != 0,
            recursion_desired: flags & 0x0100 != 0,
            recursion_available: flags & 0x0080 != 0,
            rcode: (flags & 0xf) as u8,
            qdcount: self.u16()?,
            ancount: self.u16()?,
            nscount: self.u16()?,
            arcount: self.u16()?,
        })
    }

    /// Reads a name at the cursor, following compression pointers. The cursor
    /// moves past the name's first pointer, or past its root label.
    fn name(&mut self) -> Result<Name, DecodeError> {
        let mut out: Vec<u8> = Vec::new();
        let mut cursor = self.pos;
        let mut after: Option<usize> = None;
        let mut jumps = 0usize;
        loop {
            let b = *self.buf.get(cursor).ok_or(DecodeError::Truncated)?;
            match b & 0xc0 {
                0x00 if b == 0 => {
                    out.push(0);
                    cursor += 1;
                    break;
                }
                0x00 => {
                    let len = b as usize; // at most 63 here
                    if out.len() + 1 + len + 1 > MAX_NAME_WIRE {
                        return Err(DecodeError::NameTooLong);
                    }
                    let start = cursor + 1;
                    let label = self
                        .buf
                        .get(start..start + len)
                        .ok_or(DecodeError::Truncated)?;
                    out.push(b);
                    out.extend(label.iter().map(|c| c.to_ascii_lowercase()));
                    cursor = start + len;
                }
                0xc0 => {
                    let lo = *self.buf.get(cursor + 1).ok_or(DecodeError::Truncated)?;
                    let target = (((b & 0x3f) as usize) << 8) | lo as usize;
                    // Pointers must point to earlier bytes; this rules out forward
                    // references and self-loops at once.
                    if target >= cursor {
                        return Err(DecodeError::BadPointer);
                    }
                    jumps += 1;
                    if jumps > MAX_POINTER_JUMPS {
                        return Err(DecodeError::PointerLoop);
                    }
                    after.get_or_insert(cursor + 2);
                    cursor = target;
                }
                _ => return Err(DecodeError::BadLabel),
            }
        }
        self.pos = after.unwrap_or(cursor);
        Ok(Name::from_wire_unchecked(out))
    }

    fn question(&mut self) -> Result<Question, DecodeError> {
        let name = self.name()?;
        let qtype = self.u16()?;
        let qclass = self.u16()?;
        Ok(Question {
            name,
            qtype,
            qclass,
        })
    }

    fn record(&mut self) -> Result<Record, DecodeError> {
        let name = self.name()?;
        let rtype = self.u16()?;
        let class = self.u16()?;
        let ttl = self.u32()?;
        let rdlen = self.u16()? as usize;
        let start = self.pos;
        let end = start.checked_add(rdlen).ok_or(DecodeError::Truncated)?;
        if end > self.buf.len() {
            return Err(DecodeError::Truncated);
        }
        let data = match rtype {
            TYPE_A => {
                if rdlen != 4 {
                    return Err(DecodeError::BadRdata);
                }
                let b = self.bytes(4)?;
                RData::A(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            }
            TYPE_AAAA => {
                if rdlen != 16 {
                    return Err(DecodeError::BadRdata);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(self.bytes(16)?);
                RData::Aaaa(Ipv6Addr::from(octets))
            }
            TYPE_CNAME => RData::Cname(self.name()?),
            // (A broken one is no reason to refuse a message that was asked for something else.)
            TYPE_NS | TYPE_SOA => {
                let read = self.name();
                match (read, rtype) {
                    (Ok(name), TYPE_NS) if self.pos == end => RData::Ns(name),
                    (Ok(name), TYPE_SOA) if self.pos < end => {
                        self.pos = end;
                        RData::Soa(name)
                    }
                    _ => {
                        self.pos = start;
                        RData::Other(self.bytes(rdlen)?.to_vec())
                    }
                }
            }
            TYPE_TXT => {
                // Each string is a length byte and that many bytes, all inside RDLENGTH. A record with
                // more strings than the reader takes is not an error of the message: it is ignored.
                let mut strings = Vec::new();
                while self.pos < end {
                    let len = usize::from(self.bytes(1)?[0]);
                    if self.pos + len > end {
                        return Err(DecodeError::BadRdata);
                    }
                    if strings.len() == MAX_TXT_STRINGS {
                        self.pos = end;
                        strings.clear();
                        break;
                    }
                    strings.push(self.bytes(len)?.to_vec());
                }
                if strings.is_empty() && rdlen > 0 {
                    RData::Other(Vec::new())
                } else {
                    RData::Txt(strings)
                }
            }
            TYPE_SRV => {
                let priority = self.u16()?;
                let weight = self.u16()?;
                let port = self.u16()?;
                let target = self.name()?;
                RData::Srv {
                    priority,
                    weight,
                    port,
                    target,
                }
            }
            TYPE_OPT => RData::Opt(self.bytes(rdlen)?.to_vec()),
            _ => RData::Other(self.bytes(rdlen)?.to_vec()),
        };
        // Names inside RDATA must end exactly at the declared length.
        if self.pos != end {
            return Err(DecodeError::BadRdata);
        }
        Ok(Record {
            name,
            rtype,
            class,
            ttl,
            data,
        })
    }
}
