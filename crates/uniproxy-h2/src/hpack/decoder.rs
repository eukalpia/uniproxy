use super::{
    ENTRY_OVERHEAD, HpackError, huffman,
    integer::decode_int,
    table::{DynamicTable, lookup},
};

/// Limits enforced while decoding, before the data is materialized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeLimits {
    /// RFC 9113 section 6.5.2 sense: sum over fields of `name + value + 32`.
    pub max_header_list_size: usize,
    /// Per-field bound in the same units: `name + value + 32`.
    pub max_header_size: usize,
    pub max_headers: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_header_list_size: 64 * 1024,
            max_header_size: 16 * 1024,
            max_headers: 256,
        }
    }
}

pub struct Decoder {
    table: DynamicTable,
    /// The SETTINGS_HEADER_TABLE_SIZE advertised locally; bounds accepted size updates.
    limit: usize,
    name_buf: Vec<u8>,
    value_buf: Vec<u8>,
}

impl Decoder {
    /// `max_table_size` is the SETTINGS_HEADER_TABLE_SIZE advertised by this endpoint,
    /// which is also the initial dynamic table capacity.
    pub fn new(max_table_size: usize) -> Self {
        Self {
            table: DynamicTable::new(max_table_size),
            limit: max_table_size,
            name_buf: Vec::new(),
            value_buf: Vec::new(),
        }
    }

    /// Changes the bound for accepted size updates. The current table is not
    /// changed here: the peer's encoder applies a new capacity via a size update.
    pub fn set_table_size_limit(&mut self, limit: usize) {
        self.limit = limit;
    }

    /// Decodes one complete header block. `emit(name, value, sensitive)` is called
    /// once per field in order; `sensitive` is true for never-indexed literals.
    ///
    /// On error, fields already emitted must be discarded by the caller, and the
    /// connection must be closed with COMPRESSION_ERROR.
    pub fn decode<F>(
        &mut self,
        block: &[u8],
        limits: &DecodeLimits,
        emit: &mut F,
    ) -> Result<(), HpackError>
    where
        F: FnMut(&[u8], &[u8], bool),
    {
        let mut pos = 0usize;
        let mut at_start = true;
        let mut count = 0usize;
        let mut list_size = 0usize;

        while pos < block.len() {
            let first = block[pos];
            if first & 0x80 != 0 {
                // Indexed header field (section 6.1).
                let index = decode_int(block, &mut pos, 7)?;
                count = next_count(count, limits)?;
                let (name, value) = lookup(&self.table, index).ok_or(HpackError::InvalidIndex)?;
                let unit_cap = field_cap(limits, list_size);
                let which = cap_error(limits, list_size);
                if name.len() + value.len() + ENTRY_OVERHEAD > unit_cap {
                    return Err(which);
                }
                list_size += name.len() + value.len() + ENTRY_OVERHEAD;
                self.name_buf.clear();
                self.name_buf.extend_from_slice(name);
                self.value_buf.clear();
                self.value_buf.extend_from_slice(value);
                emit(&self.name_buf, &self.value_buf, false);
                at_start = false;
            } else if first & 0xe0 == 0x20 {
                // Dynamic table size update (section 6.3): only at the start of a block.
                if !at_start {
                    return Err(HpackError::SizeUpdateNotAtStart);
                }
                let size = decode_int(block, &mut pos, 5)?;
                if size > self.limit {
                    return Err(HpackError::SizeUpdateTooLarge);
                }
                self.table.set_max_size(size);
            } else {
                // Literal header field (sections 6.2.1 to 6.2.3).
                let (prefix, incremental) = if first & 0xc0 == 0x40 {
                    (6, true)
                } else {
                    (4, false)
                };
                let sensitive = first & 0xf0 == 0x10;
                let name_index = decode_int(block, &mut pos, prefix)?;
                count = next_count(count, limits)?;

                let unit_cap = field_cap(limits, list_size);
                let which = cap_error(limits, list_size);
                let name_max = unit_cap.saturating_sub(ENTRY_OVERHEAD);
                if name_index == 0 {
                    decode_string(block, &mut pos, &mut self.name_buf, name_max, which)?;
                } else {
                    let (name, _) =
                        lookup(&self.table, name_index).ok_or(HpackError::InvalidIndex)?;
                    self.name_buf.clear();
                    self.name_buf.extend_from_slice(name);
                }
                if self.name_buf.len() + ENTRY_OVERHEAD > unit_cap {
                    return Err(which);
                }
                let value_max = unit_cap - ENTRY_OVERHEAD - self.name_buf.len();
                decode_string(block, &mut pos, &mut self.value_buf, value_max, which)?;

                list_size += self.name_buf.len() + self.value_buf.len() + ENTRY_OVERHEAD;
                emit(&self.name_buf, &self.value_buf, sensitive);
                if incremental {
                    self.table.insert(&self.name_buf, &self.value_buf);
                }
                at_start = false;
            }
        }
        Ok(())
    }

    /// Introspection for tests and metrics: dynamic table entries, newest first.
    pub fn dynamic_table_entries(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
        self.table.entries()
    }

    /// Current dynamic table size in RFC 7541 units (sum of `name + value + 32`).
    pub fn dynamic_table_size(&self) -> usize {
        self.table.size()
    }

    /// Current dynamic table capacity in RFC 7541 units.
    pub fn table_max_size(&self) -> usize {
        self.table.max_size()
    }
}

fn next_count(count: usize, limits: &DecodeLimits) -> Result<usize, HpackError> {
    if count >= limits.max_headers {
        Err(HpackError::TooManyHeaders)
    } else {
        Ok(count + 1)
    }
}

/// Room left for the next field, in `name + value + 32` units: the smaller of the
/// per-field bound and what remains of the header list.
fn field_cap(limits: &DecodeLimits, list_size: usize) -> usize {
    limits
        .max_header_size
        .min(limits.max_header_list_size.saturating_sub(list_size))
}

/// Which error to report when the next field exceeds `field_cap`.
fn cap_error(limits: &DecodeLimits, list_size: usize) -> HpackError {
    if limits.max_header_size <= limits.max_header_list_size.saturating_sub(list_size) {
        HpackError::HeaderTooLarge
    } else {
        HpackError::HeaderListTooLarge
    }
}

/// Decodes a string literal (section 5.2) into `out`, refusing anything longer than `max`.
/// Raw strings are checked before copying; Huffman strings are checked while decoding.
fn decode_string(
    block: &[u8],
    pos: &mut usize,
    out: &mut Vec<u8>,
    max: usize,
    too_big: HpackError,
) -> Result<(), HpackError> {
    let huffman_coded = *block.get(*pos).ok_or(HpackError::Truncated)? & 0x80 != 0;
    let len = decode_int(block, pos, 7)?;
    let raw = block
        .get(*pos..)
        .and_then(|rest| rest.get(..len))
        .ok_or(HpackError::Truncated)?;
    *pos += len;
    out.clear();
    if huffman_coded {
        huffman::decode(raw, out, max).map_err(|e| match e {
            huffman::DecodeFailure::TooLarge => too_big,
            huffman::DecodeFailure::Invalid => HpackError::InvalidHuffman,
        })
    } else if raw.len() > max {
        Err(too_big)
    } else {
        out.extend_from_slice(raw);
        Ok(())
    }
}
