use super::{
    HpackError, huffman,
    integer::encode_int,
    table::{DynamicTable, STATIC_LEN},
    tables::STATIC_TABLE,
};

/// How a field may be entered into the dynamic table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Indexing {
    /// Literal with incremental indexing: the field is added to the dynamic table.
    Incremental,
    /// Literal without indexing: not added, may be indexed by intermediaries.
    Without,
    /// Never-indexed literal: not added, and must not be re-encoded as indexed.
    Never,
}

pub struct Encoder {
    table: DynamicTable,
    /// The peer's SETTINGS_HEADER_TABLE_SIZE; the capacity may not exceed it.
    limit: usize,
    /// Capacity changes since the last block: (smallest, latest). Applied, and
    /// signalled, at the start of the next block.
    pending: Option<(usize, usize)>,
    huffman: bool,
}

impl Encoder {
    /// `limit` is the peer's SETTINGS_HEADER_TABLE_SIZE; the initial capacity.
    pub fn new(limit: usize) -> Self {
        Self {
            table: DynamicTable::new(limit),
            limit,
            pending: None,
            huffman: true,
        }
    }

    /// Changes the table capacity. Must not exceed the limit. The size update is
    /// emitted, and the capacity applied, at the start of the next block.
    pub fn set_max_table_size(&mut self, size: usize) -> Result<(), HpackError> {
        if size > self.limit {
            return Err(HpackError::SizeUpdateTooLarge);
        }
        self.pending = Some(match self.pending {
            None => (size, size),
            Some((min, _)) => (min.min(size), size),
        });
        Ok(())
    }

    /// Changes the peer's limit. If the capacity exceeds it, or the one that waits for the next block,
    /// it is reduced.
    pub fn set_table_size_limit(&mut self, limit: usize) {
        self.limit = limit;
        let (min, last) = self.pending.unwrap_or((self.table.max_size(), self.table.max_size()));
        if self.table.max_size() > limit || last > limit {
            self.pending = Some((min.min(limit), last.min(limit)));
        }
    }

    /// Enables or disables Huffman coding of string literals. Enabled by default;
    /// a string is Huffman-coded when the coded form is not longer (RFC 7541
    /// Appendix C.6.2 codes "307" this way, which ties with the raw form).
    pub fn set_huffman(&mut self, enabled: bool) {
        self.huffman = enabled;
    }

    /// Introspection for tests and metrics: dynamic table entries, newest first.
    pub fn dynamic_table_entries(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
        self.table.entries()
    }

    /// Current dynamic table size in RFC 7541 units.
    pub fn dynamic_table_size(&self) -> usize {
        self.table.size()
    }

    /// Encodes one header block, appending to `out`.
    pub fn encode<'a, I>(&mut self, headers: I, out: &mut Vec<u8>)
    where
        I: IntoIterator<Item = (&'a [u8], &'a [u8], Indexing)>,
    {
        if let Some((min, last)) = self.pending.take() {
            // The decoder sees the same sequence, so the table evolves identically.
            if min < last {
                encode_int(out, 0x20, 5, min);
                self.table.set_max_size(min);
            }
            encode_int(out, 0x20, 5, last);
            self.table.set_max_size(last);
        }
        for (name, value, indexing) in headers {
            self.encode_field(name, value, indexing, out);
        }
    }

    fn encode_field(&mut self, name: &[u8], value: &[u8], indexing: Indexing, out: &mut Vec<u8>) {
        if indexing != Indexing::Never
            && let Some(index) = self.find_full(name, value)
        {
            encode_int(out, 0x80, 7, index);
            return;
        }
        let (high, prefix) = match indexing {
            Indexing::Incremental => (0x40, 6),
            Indexing::Without => (0x00, 4),
            Indexing::Never => (0x10, 4),
        };
        match self.find_name(name) {
            Some(index) => encode_int(out, high, prefix, index),
            None => {
                encode_int(out, high, prefix, 0);
                self.encode_string(name, out);
            }
        }
        self.encode_string(value, out);
        if indexing == Indexing::Incremental {
            self.table.insert(name, value);
        }
    }

    /// Index of an exact (name, value) match: static table first, then dynamic.
    fn find_full(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        if let Some(i) = STATIC_TABLE
            .iter()
            .position(|&(n, v)| n == name && v == value)
        {
            return Some(i + 1);
        }
        self.table
            .entries()
            .position(|(n, v)| n == name && v == value)
            .map(|p| STATIC_LEN + 1 + p)
    }

    /// Index of a name match: static table first, then dynamic.
    fn find_name(&self, name: &[u8]) -> Option<usize> {
        if let Some(i) = STATIC_TABLE.iter().position(|&(n, _)| n == name) {
            return Some(i + 1);
        }
        self.table
            .entries()
            .position(|(n, _)| n == name)
            .map(|p| STATIC_LEN + 1 + p)
    }

    fn encode_string(&self, s: &[u8], out: &mut Vec<u8>) {
        if self.huffman {
            let coded = huffman::encoded_len(s);
            if coded <= s.len() {
                encode_int(out, 0x80, 7, coded);
                huffman::encode(s, out);
                return;
            }
        }
        encode_int(out, 0x00, 7, s.len());
        out.extend_from_slice(s);
    }
}
