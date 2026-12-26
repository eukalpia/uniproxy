//! Wire format: frame headers, control and error messages, and the stick-table messages
//! (define, update, ack, switch). Byte layouts follow `peer_prepare_*` and
//! `peer_treat_*` in `reference/haproxy/src/peers.c`; each encoder cites the function it
//! mirrors. Encoders are pure. Decoders take the table layout they need as an argument.

use crate::error::Error;
use crate::table::{
    DATA_TYPE_COUNT, DataType, Freq, KeyType, MAX_ARRAY_LEN, MAX_NAME_LEN, Scalar, StdType,
    TableDef, string_key,
};
use crate::varint::{decode_varint, encode_varint};

/// Message class: control (resync and heartbeat), fixed two-byte messages.
pub const CLASS_CONTROL: u8 = 0;
/// Message class: error, fixed two-byte messages.
pub const CLASS_ERROR: u8 = 1;
/// Message class: stick-table data.
pub const CLASS_STICKTABLE: u8 = 10;
/// Reserved class. Receiving it is a protocol error.
pub const CLASS_RESERVED: u8 = 255;

/// Control: full resync requested (peers.c `PEER_MSG_CTRL_RESYNCREQ`).
pub const CTRL_RESYNC_REQUEST: u8 = 0;
/// Control: resync finished, the sender is up to date.
pub const CTRL_RESYNC_FINISHED: u8 = 1;
/// Control: resync finished, the sender is not up to date.
pub const CTRL_RESYNC_PARTIAL: u8 = 2;
/// Control: acknowledges a finished or partial resync.
pub const CTRL_RESYNC_CONFIRM: u8 = 3;
/// Control: heartbeat.
pub const CTRL_HEARTBEAT: u8 = 4;

/// Error: protocol error (`PEER_MSG_ERR_PROTOCOL`).
pub const ERR_PROTOCOL: u8 = 0;
/// Error: size limit reached (`PEER_MSG_ERR_SIZELIMIT`).
pub const ERR_SIZE_LIMIT: u8 = 1;

/// Stick-table entry update, with an identifier.
pub const STKT_UPDATE: u8 = 0x80;
/// Stick-table entry update, incremental (id is the previous id plus one).
pub const STKT_INCUPDATE: u8 = 0x81;
/// Stick-table define. Also the table switch on the wire (`peer_prepare_switchmsg`).
pub const STKT_DEFINE: u8 = 0x82;
/// Stick-table switch (decoded; HAProxy never sends it).
pub const STKT_SWITCH: u8 = 0x83;
/// Stick-table update acknowledgement.
pub const STKT_ACK: u8 = 0x84;
/// Stick-table entry update, with an identifier and a remaining lifetime.
pub const STKT_UPDATE_TIMED: u8 = 0x85;
/// Stick-table entry update, incremental, with a remaining lifetime.
pub const STKT_INCUPDATE_TIMED: u8 = 0x86;

/// Largest message body accepted or sent (`trash.size` in HAProxy's peer receive path).
pub const MAX_BODY_LEN: usize = 64 * 1024;

/// One frame of the byte stream, borrowed from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Message class.
    pub class: u8,
    /// Message type within the class.
    pub kind: u8,
    /// Body. Empty for two-byte messages.
    pub body: &'a [u8],
}

/// Splits one frame off the front of `buf`.
///
/// Returns `Ok(None)` when the frame is incomplete. Types with bit 7 set carry an encoded
/// body length (peers.c `peer_recv_msg`). Lengths above [`MAX_BODY_LEN`] are refused before
/// the body arrives.
pub fn parse_frame(buf: &[u8]) -> Result<Option<(Frame<'_>, usize)>, Error> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let (class, kind) = (buf[0], buf[1]);
    if kind & 0x80 == 0 {
        return Ok(Some((
            Frame {
                class,
                kind,
                body: &[],
            },
            2,
        )));
    }
    let (len, n) = match decode_varint(&buf[2..]) {
        Ok(v) => v,
        Err(Error::Truncated) => return Ok(None),
        Err(e) => return Err(e),
    };
    if len > MAX_BODY_LEN as u64 {
        return Err(Error::TooLarge("message body"));
    }
    let start = 2 + n;
    let end = start + len as usize;
    if buf.len() < end {
        return Ok(None);
    }
    Ok(Some((
        Frame {
            class,
            kind,
            body: &buf[start..end],
        },
        end,
    )))
}

fn encode_frame(class: u8, kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![class, kind];
    if kind & 0x80 != 0 {
        encode_varint(&mut out, body.len() as u64);
    }
    out.extend_from_slice(body);
    out
}

/// A two-byte control message (`peer_prepare_control_msg`).
pub fn control_frame(kind: u8) -> Vec<u8> {
    vec![CLASS_CONTROL, kind]
}

/// A two-byte error message (`peer_prepare_error_msg`).
pub fn error_frame(kind: u8) -> Vec<u8> {
    vec![CLASS_ERROR, kind]
}

/// Bounds-checked reader over a message body. Every failure is a protocol error, since the
/// body length is already known.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn varint(&mut self) -> Result<u64, Error> {
        let (v, n) = decode_varint(&self.buf[self.pos..]).map_err(|e| match e {
            Error::Truncated => Error::Malformed("truncated body"),
            _ => Error::Malformed("integer overflow"),
        })?;
        self.pos += n;
        Ok(v)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or(Error::Malformed("truncated body"))?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u32_be(&mut self) -> Result<u32, Error> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u32_varint(&mut self) -> Result<u32, Error> {
        u32::try_from(self.varint()?).map_err(|_| Error::Malformed("value exceeds 32 bits"))
    }
}

/// A decoded define message (`peer_treat_definemsg`). Fields keep their wire widths; use
/// [`Layout::from_define`] to interpret them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefineMsg {
    /// The sender's id for this table. Used in acks and switches.
    pub local_id: u64,
    /// Table name, as bytes.
    pub name: Vec<u8>,
    /// Raw key type number.
    pub key_type: u64,
    /// Key length.
    pub key_len: u64,
    /// Entry lifetime, milliseconds.
    pub expire_ms: u64,
    /// Data types the sender pushes, in wire order, with their parameters.
    pub data: Vec<WireData>,
    /// Whether the bitfield has a bit this crate does not know (the table is then unusable).
    pub unknown_bits: bool,
}

/// One data type announced by a define message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireData {
    /// The data type.
    pub ty: DataType,
    /// Element count (1 for scalars).
    pub nbelem: u32,
    /// Frequency period in ms (0 when the type has none).
    pub period_ms: u32,
}

/// Parses the body of a define message. The message is the table-switch on the wire too.
pub fn parse_define(body: &[u8]) -> Result<DefineMsg, Error> {
    let mut c = Cursor::new(body);
    let local_id = c.varint()?;
    if local_id == 0 {
        return Err(Error::Malformed("table id 0"));
    }
    let name_len = c.varint()?;
    if name_len == 0 || name_len > MAX_NAME_LEN as u64 {
        return Err(Error::Malformed("table name length"));
    }
    let name = c.bytes(name_len as usize)?.to_vec();
    let key_type = c.varint()?;
    let key_len = c.varint()?;
    let bits = c.varint()?;
    // HAProxy tolerates a missing expire. The protocol document calls it mandatory.
    let expire_ms = c.varint()?;
    let unknown_bits = bits >> DATA_TYPE_COUNT != 0;
    let mut data = Vec::new();
    if !unknown_bits {
        for id in 0..DATA_TYPE_COUNT {
            if bits & (1u64 << id) == 0 {
                continue;
            }
            let ty = DataType::from_id(id).ok_or(Error::Malformed("data type"))?;
            let frq = ty.std_type() == StdType::Frqp;
            if ty.is_array() {
                if c.varint()? != u64::from(id) {
                    return Err(Error::Malformed("array parameter id"));
                }
                let n = c.varint()?;
                if n == 0 || n > u64::from(MAX_ARRAY_LEN) {
                    return Err(Error::Malformed("array length"));
                }
                let period_ms = if frq { c.u32_varint()? } else { 0 };
                data.push(WireData {
                    ty,
                    nbelem: n as u32,
                    period_ms,
                });
            } else if frq {
                if c.varint()? != u64::from(id) {
                    return Err(Error::Malformed("frequency parameter id"));
                }
                data.push(WireData {
                    ty,
                    nbelem: 1,
                    period_ms: c.u32_varint()?,
                });
            } else {
                data.push(WireData {
                    ty,
                    nbelem: 1,
                    period_ms: 0,
                });
            }
        }
    }
    Ok(DefineMsg {
        local_id,
        name,
        key_type,
        key_len,
        expire_ms,
        data,
        unknown_bits,
    })
}

/// Encodes a define message for a local table (`peer_prepare_switchmsg`).
///
/// Layout: varint local id, varint name length and name, varint key type, varint key size,
/// varint data bitfield, varint expire, then for each array or frequency type in bit order:
/// its id and element count (array) and its period (frequency). A simple frequency type
/// writes its id and period.
pub fn encode_define_frame(local_id: u32, def: &TableDef) -> Vec<u8> {
    let mut b = Vec::new();
    encode_varint(&mut b, u64::from(local_id));
    encode_varint(&mut b, def.name.len() as u64);
    b.extend_from_slice(def.name.as_bytes());
    encode_varint(&mut b, def.key_type.wire());
    encode_varint(&mut b, def.key_len as u64);
    let bits = def
        .data
        .iter()
        .fold(0u64, |acc, s| acc | (1u64 << s.ty.id()));
    encode_varint(&mut b, bits);
    encode_varint(&mut b, u64::from(def.expire_ms));
    for s in &def.data {
        let id = u64::from(s.ty.id());
        let frq = s.ty.std_type() == StdType::Frqp;
        if s.ty.is_array() {
            encode_varint(&mut b, id);
            encode_varint(&mut b, u64::from(s.nbelem));
            if frq {
                encode_varint(&mut b, u64::from(s.period_ms));
            }
        } else if frq {
            encode_varint(&mut b, id);
            encode_varint(&mut b, u64::from(s.period_ms));
        }
    }
    encode_frame(CLASS_STICKTABLE, STKT_DEFINE, &b)
}

/// The layout a receiver uses to read the updates that follow a define: key type and length
/// and the data types with their element counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// Key type.
    pub key_type: KeyType,
    /// Key length.
    pub key_len: usize,
    /// Data types in wire order, with element counts.
    pub data: Vec<(DataType, u32)>,
}

impl Layout {
    /// Builds the layout for a parsed define, or `None` if its key type is unknown.
    pub fn from_define(d: &DefineMsg) -> Option<Self> {
        Some(Self {
            key_type: KeyType::from_wire(d.key_type)?,
            key_len: usize::try_from(d.key_len).ok()?,
            data: d.data.iter().map(|w| (w.ty, w.nbelem)).collect(),
        })
    }
}

/// What to put in one update message. `values` follows the definition's data order.
#[derive(Debug, Clone, Copy)]
pub struct OutUpdate<'a> {
    /// Update id, sent when the receiver cannot infer it.
    pub update_id: Option<u32>,
    /// Remaining lifetime in ms. Sent as a timed update.
    pub expire_ms: Option<u32>,
    /// The entry key, already validated against the definition.
    pub key: &'a [u8],
    /// Values of each data type of the definition.
    pub values: &'a [Vec<Scalar>],
}

/// Encodes one entry update (`peer_prepare_updatemsg`). The type byte is chosen from the
/// presence of the id and of the lifetime. Frequency ages are `now - tick` truncated to 32
/// bits, as HAProxy does.
pub fn encode_update_frame(now: u64, def: &TableDef, out: &OutUpdate<'_>) -> Vec<u8> {
    let kind = match (out.update_id.is_some(), out.expire_ms.is_some()) {
        (true, false) => STKT_UPDATE,
        (false, false) => STKT_INCUPDATE,
        (true, true) => STKT_UPDATE_TIMED,
        (false, true) => STKT_INCUPDATE_TIMED,
    };
    let mut b = Vec::new();
    if let Some(id) = out.update_id {
        b.extend_from_slice(&id.to_be_bytes());
    }
    if let Some(e) = out.expire_ms {
        b.extend_from_slice(&e.to_be_bytes());
    }
    match def.key_type {
        KeyType::Str => {
            encode_varint(&mut b, out.key.len() as u64);
            b.extend_from_slice(out.key);
        }
        _ => b.extend_from_slice(out.key),
    }
    for vals in out.values {
        for v in vals {
            encode_scalar(&mut b, now, *v);
        }
    }
    encode_frame(CLASS_STICKTABLE, kind, &b)
}

fn encode_scalar(b: &mut Vec<u8>, now: u64, v: Scalar) {
    match v {
        // An int is widened to 64 bits by sign extension before varint encoding.
        Scalar::Sint(i) => encode_varint(b, i as i64 as u64),
        Scalar::Uint(u) => encode_varint(b, u64::from(u)),
        Scalar::Ull(u) => encode_varint(b, u),
        Scalar::Freq(Freq {
            tick_ms,
            curr,
            prev,
        }) => {
            encode_varint(b, u64::from(now.wrapping_sub(tick_ms) as u32));
            encode_varint(b, u64::from(curr));
            encode_varint(b, u64::from(prev));
        }
    }
}

/// A decoded entry update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryUpdate {
    /// The update id, if the message carried one.
    pub update_id: Option<u32>,
    /// The remaining lifetime, if the message was timed.
    pub expire_ms: Option<u32>,
    /// The key.
    pub key: Vec<u8>,
    /// Values by data type, in the order of the layout. Dictionary types are consumed and not
    /// reported.
    pub values: Vec<(DataType, Vec<Scalar>)>,
}

/// Decodes the body of an entry update (`peer_treat_updatemsg`) with the sender's layout.
///
/// Trailing bytes after the last declared value are ignored, as HAProxy does, so a newer
/// sender can append fields. Reading past the body is a protocol error.
pub fn parse_update(
    kind: u8,
    body: &[u8],
    now: u64,
    layout: &Layout,
) -> Result<EntryUpdate, Error> {
    let has_id = kind == STKT_UPDATE || kind == STKT_UPDATE_TIMED;
    let timed = kind == STKT_UPDATE_TIMED || kind == STKT_INCUPDATE_TIMED;
    let mut c = Cursor::new(body);
    let update_id = if has_id { Some(c.u32_be()?) } else { None };
    let expire_ms = if timed { Some(c.u32_be()?) } else { None };
    let key = match layout.key_type {
        KeyType::Str => {
            let n = c.varint()?;
            if n > layout.key_len as u64 {
                return Err(Error::Malformed("key longer than table key"));
            }
            string_key(c.bytes(n as usize)?, layout.key_len).to_vec()
        }
        KeyType::Bin => c.bytes(layout.key_len)?.to_vec(),
        KeyType::Sint | KeyType::Ipv4 => c.bytes(4)?.to_vec(),
        KeyType::Ipv6 => c.bytes(16)?.to_vec(),
    };
    let mut values = Vec::with_capacity(layout.data.len());
    for &(ty, nbelem) in &layout.data {
        if ty.std_type() == StdType::Dict {
            // server_key: varint length, then that many bytes. 0 means "no value".
            let n = c.varint()?;
            let n = usize::try_from(n).map_err(|_| Error::Malformed("dictionary length"))?;
            c.bytes(n)?;
            continue;
        }
        let count = if ty.is_array() { nbelem } else { 1 };
        let mut vals = Vec::with_capacity(count as usize);
        for _ in 0..count {
            vals.push(read_scalar(ty.std_type(), &mut c, now)?);
        }
        values.push((ty, vals));
    }
    Ok(EntryUpdate {
        update_id,
        expire_ms,
        key,
        values,
    })
}

fn read_scalar(std: StdType, c: &mut Cursor<'_>, now: u64) -> Result<Scalar, Error> {
    Ok(match std {
        // Integers are stored in 32-bit fields. A wider value keeps its low 32 bits.
        StdType::Sint => Scalar::Sint(c.varint()? as u32 as i32),
        StdType::Uint => Scalar::Uint(c.varint()? as u32),
        StdType::Ull => Scalar::Ull(c.varint()?),
        StdType::Frqp => {
            let age = c.varint()? as u32;
            let curr = c.varint()? as u32;
            let prev = c.varint()? as u32;
            Scalar::Freq(Freq {
                // An age older than the clock means a tick before its start: 0.
                tick_ms: now.saturating_sub(u64::from(age)) & !1,
                curr,
                prev,
            })
        }
        StdType::Dict => return Err(Error::Malformed("dictionary value")),
    })
}

/// Encodes an ack (`peer_prepare_ackmsg`): varint table id as known by the update sender,
/// then the last committed update id as big-endian u32.
pub fn encode_ack_frame(table_id: u32, update_id: u32) -> Vec<u8> {
    let mut b = Vec::new();
    encode_varint(&mut b, u64::from(table_id));
    b.extend_from_slice(&update_id.to_be_bytes());
    encode_frame(CLASS_STICKTABLE, STKT_ACK, &b)
}

/// Decodes an ack body into `(table id, update id)`.
pub fn parse_ack(body: &[u8]) -> Result<(u32, u32), Error> {
    let mut c = Cursor::new(body);
    let table = c.u32_varint()?;
    let update = c.u32_be()?;
    Ok((table, update))
}

/// Encodes a table switch (type 0x83). HAProxy does not send it, but it decodes it.
pub fn encode_switch_frame(table_id: u32) -> Vec<u8> {
    let mut b = Vec::new();
    encode_varint(&mut b, u64::from(table_id));
    encode_frame(CLASS_STICKTABLE, STKT_SWITCH, &b)
}

/// Decodes a switch body into the table id.
pub fn parse_switch(body: &[u8]) -> Result<u32, Error> {
    Cursor::new(body).u32_varint()
}
