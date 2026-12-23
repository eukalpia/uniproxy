//! The fixed header and the Remaining Length, then the body by packet type (HAProxy's
//! `mqtt_validate_message` and `mqtt_field_value`).

use super::names::{Field, Value, CONNACK, CONNECT, PUBLISH};
use super::read::Reader;
use super::{connack, connect};

/// What the fixed header and the Remaining Length say about the message.
pub enum Frame<'a> {
    Invalid,
    /// Fewer bytes than the Remaining Length announces.
    NeedMore,
    /// The whole body is there. Its packet type decides what is parsed.
    Body { ptype: u8, body: &'a [u8] },
}

/// The flags a packet type must have. PUBLISH may have any flags.
fn expected_flags(ptype: u8) -> u8 {
    match ptype {
        6 | 8 | 10 => 0x02,
        _ => 0,
    }
}

pub fn frame(msg: &[u8]) -> Frame<'_> {
    if msg.len() < 2 {
        return Frame::NeedMore;
    }
    let Some((&first, rest)) = msg.split_first() else {
        return Frame::NeedMore;
    };
    let ptype = first >> 4;
    let flags = first & 0x0F;
    if ptype == 0 || (ptype != PUBLISH && flags != expected_flags(ptype)) {
        return Frame::Invalid;
    }
    if rest.len() < 4 && rest.iter().all(|b| b & 0x80 != 0) {
        return Frame::NeedMore;
    }
    let mut r = Reader::new(rest);
    let Some(remaining) = r.varint() else {
        return Frame::Invalid;
    };
    let Ok(remaining) = usize::try_from(remaining) else {
        return Frame::Invalid;
    };
    // What comes after the packet is the next one.
    match r.take(remaining) {
        Some(body) => Frame::Body { ptype, body },
        None => Frame::NeedMore,
    }
}

/// Whether the message is a valid CONNECT or CONNACK. Other packet types are invalid, as in
/// HAProxy. `None` while more bytes are needed.
pub fn is_valid(msg: &[u8]) -> Option<bool> {
    match frame(msg) {
        Frame::Invalid => Some(false),
        Frame::NeedMore => None,
        Frame::Body { ptype, body } => Some(match ptype {
            CONNECT => connect::parse(body).is_some(),
            CONNACK => connack::parse(body).is_some(),
            _ => false,
        }),
    }
}

/// The value of `field` in `msg`, when `msg` is a valid packet of type `ptype`.
pub fn field_value(msg: &[u8], ptype: u8, field: Field) -> Option<Value<'_>> {
    let Frame::Body { ptype: found, body } = frame(msg) else {
        return None;
    };
    if found != ptype {
        return None;
    }
    match found {
        CONNECT => connect::parse(body).and_then(|c| connect::value(&c, field)),
        CONNACK => connack::parse(body).and_then(|a| connack::value(&a, field)),
        _ => None,
    }
}
