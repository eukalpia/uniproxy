//! KV lists (SPOE.txt 3.2): a sequence of `<KV-NAME:STRING><KV-VALUE:TYPED-DATA>`.

use crate::data::{Data, decode_from};
use crate::error::Error;
use crate::wire::{Reader, put_string};

/// Maximum number of items in a list, for NOTIFY messages, actions and KV lists alike.
pub const MAX_ITEMS: usize = 256;

/// Decodes a KV list. Duplicate keys are kept in order; callers decide what to do with them.
pub(crate) fn decode_kv(payload: &[u8]) -> Result<Vec<(Vec<u8>, Data)>, Error> {
    let mut r = Reader::new(payload);
    let mut items = Vec::new();
    while !r.is_empty() {
        if items.len() == MAX_ITEMS {
            return Err(Error::Malformed("KV list has more than 256 items"));
        }
        let key = r.string()?;
        if key.is_empty() {
            return Err(Error::Malformed("empty KV key"));
        }
        let value = decode_from(&mut r)?;
        items.push((key.to_vec(), value));
    }
    Ok(items)
}

/// Appends one `<name><value>` item.
pub(crate) fn put_item(out: &mut Vec<u8>, name: &str, value: &Data) {
    put_string(out, name.as_bytes());
    value.encode(out);
}

/// Appends a STRING item.
pub(crate) fn put_str(out: &mut Vec<u8>, name: &str, value: &str) {
    put_item(out, name, &Data::String(value.as_bytes().to_vec()));
}
