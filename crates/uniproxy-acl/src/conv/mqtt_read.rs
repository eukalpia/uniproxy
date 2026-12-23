//! Bounded reads of MQTT wire data. Every read checks the bytes that are left first, so a short
//! or hostile packet gives `None` and never panics.

/// The bytes of one packet body that are still unread.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Takes `n` bytes, or `None` when fewer are left.
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let head = self.rest.get(..n)?;
        self.rest = self.rest.get(n..)?;
        Some(head)
    }

    pub fn u8(&mut self) -> Option<u8> {
        let (&b, tail) = self.rest.split_first()?;
        self.rest = tail;
        Some(b)
    }

    pub fn u16(&mut self) -> Option<u16> {
        let b = <[u8; 2]>::try_from(self.take(2)?).ok()?;
        Some(u16::from_be_bytes(b))
    }

    pub fn u32(&mut self) -> Option<u32> {
        let b = <[u8; 4]>::try_from(self.take(4)?).ok()?;
        Some(u32::from_be_bytes(b))
    }

    /// A string: a 2-byte length, then that many bytes.
    pub fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    /// A Variable Byte Integer of at most four bytes. HAProxy takes one that is cut short for its
    /// first part; here it is not a number.
    pub fn varint(&mut self) -> Option<u32> {
        let mut value = 0u32;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            value |= u32::from(b & 0x7F) << shift;
            if b < 0x80 {
                return Some(value);
            }
            shift += 7;
            if shift == 28 {
                return None;
            }
        }
    }
}
