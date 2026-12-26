//! The QPACK encoder and decoder streams (RFC 9204 section 4.2) as seen by a connection that
//! uses no dynamic table.

/// Set Dynamic Table Capacity 0 (4.3.1): the only encoder instruction we accept, since our
/// advertised capacity is 0. Its prefix integer is 0, so the instruction is the single byte
/// `001 00000`. Anything else is an insert or a larger capacity, and both are an error.
pub(crate) fn encoder_stream_bytes_ok(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0x20)
}

/// Where the peer's decoder stream is inside an instruction. Only the Stream Cancellation
/// prefix integer can run on into more bytes, and those are skipped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DecoderStream {
    continuation: Option<u8>,
}

/// The longest prefix integer we read past its first byte: 62 bits in 7-bit groups.
const MAX_CONTINUATION: u8 = 10;

impl DecoderStream {
    /// Checks the peer's decoder instructions (4.4) and returns how many instructions started.
    /// Section Acknowledgment and Insert Count Increment both refer to dynamic table entries,
    /// which we never create, so they are errors (4.4.1 and 4.4.3). Stream Cancellation (4.4.2)
    /// is accepted and ignored: nothing of ours waits on it. `Err` means QPACK_DECODER_STREAM_ERROR.
    pub(crate) fn accept(&mut self, bytes: &[u8]) -> Result<usize, ()> {
        let mut count = 0;
        for &b in bytes {
            if let Some(n) = self.continuation {
                if b & 0x80 == 0 {
                    self.continuation = None;
                } else if n >= MAX_CONTINUATION {
                    return Err(());
                } else {
                    self.continuation = Some(n + 1);
                }
                continue;
            }
            match b >> 6 {
                0b01 => {
                    count += 1;
                    if b & 0x3f == 0x3f {
                        self.continuation = Some(0);
                    }
                }
                _ => return Err(()),
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_capacity_zero_is_accepted_on_the_encoder_stream() {
        assert!(encoder_stream_bytes_ok(&[0x20, 0x20]));
        assert!(!encoder_stream_bytes_ok(&[0x20, 0x21]));
        assert!(!encoder_stream_bytes_ok(&[0x80])); // insert with name reference
        assert!(!encoder_stream_bytes_ok(&[0x40])); // insert with literal name
        assert!(!encoder_stream_bytes_ok(&[0x00])); // duplicate
    }

    #[test]
    fn decoder_stream_rules() {
        let mut d = DecoderStream::default();
        assert!(d.accept(&[0x41]).is_ok(), "cancellation of stream 1 is ignored");
        assert!(d.accept(&[0x7f, 0x01]).is_ok(), "cancellation with a long id");
        assert!(d.accept(&[0x80]).is_err(), "section acknowledgment");
        assert!(d.accept(&[0x00]).is_err(), "increment 0");
        assert!(d.accept(&[0x01]).is_err(), "increment 1");
    }
}
