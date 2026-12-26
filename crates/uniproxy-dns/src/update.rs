//! The message that adds or removes one TXT record of a zone (RFC 2136). Whoever sends it signs it
//! (TSIG), for no server takes a change from anybody.

use crate::name::Name;
use crate::wire::{CLASS_IN, TYPE_SOA, TYPE_TXT};

/// OPCODE of an update.
pub const OPCODE_UPDATE: u8 = 5;
/// The class of a record that is to be removed, the very one with this data (RFC 2136, 2.5.4).
const CLASS_NONE: u16 = 254;

/// What becomes of the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// It is added beside those that the name has already, and lives so many seconds in caches.
    Add {
        /// TTL.
        ttl: u32,
    },
    /// It is removed, and no other of the name.
    Remove,
}

/// The update of the record `name` TXT `value` in `zone`. `value`: at most 255 bytes, one character
/// string; what is longer is cut into several.
pub fn encode_txt_update(id: u16, zone: &Name, name: &Name, value: &[u8], change: Change) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + 2 * name.as_wire().len() + value.len() + 32);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[OPCODE_UPDATE << 3, 0]);
    // One zone, no prerequisites, one change, nothing more.
    for count in [1u16, 0, 1, 0] {
        out.extend_from_slice(&count.to_be_bytes());
    }
    out.extend_from_slice(zone.as_wire());
    out.extend_from_slice(&TYPE_SOA.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    let (class, ttl) = match change {
        Change::Add { ttl } => (CLASS_IN, ttl),
        Change::Remove => (CLASS_NONE, 0),
    };
    out.extend_from_slice(name.as_wire());
    out.extend_from_slice(&TYPE_TXT.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    let strings: Vec<&[u8]> = if value.is_empty() { vec![&[]] } else { value.chunks(255).collect() };
    let len: usize = strings.iter().map(|s| 1 + s.len()).sum();
    out.extend_from_slice(&(len as u16).to_be_bytes());
    for s in strings {
        out.push(s.len() as u8);
        out.extend_from_slice(s);
    }
    out
}
