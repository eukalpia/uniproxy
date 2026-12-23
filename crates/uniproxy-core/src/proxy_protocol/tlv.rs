//! The fields behind the addresses of a v2 header (2.2 of the specification): each has a type, a
//! length and a value.

use std::rc::Rc;

use uniproxy_acl::conv::crc32c;

use super::ProxyError;

/// The types that the specification gives a meaning.
pub mod kind {
    pub const ALPN: u8 = 0x01;
    pub const AUTHORITY: u8 = 0x02;
    pub const CRC32C: u8 = 0x03;
    pub const NOOP: u8 = 0x04;
    pub const UNIQUE_ID: u8 = 0x05;
    /// Its value is one byte of flags, four of the result of the check of the client's
    /// certificate, and then the fields 0x21 to 0x25.
    pub const SSL: u8 = 0x20;
    pub const SSL_VERSION: u8 = 0x21;
    pub const SSL_CN: u8 = 0x22;
    pub const SSL_CIPHER: u8 = 0x23;
    pub const SSL_SIG_ALG: u8 = 0x24;
    pub const SSL_KEY_ALG: u8 = 0x25;
    pub const NETNS: u8 = 0x30;
}

/// The flags and the result that stand before the fields in [`kind::SSL`].
pub(super) const SSL_FIXED: usize = 5;

/// One field after another. `None` for the one whose length does not fit, which is the last.
fn fields(raw: &[u8]) -> impl Iterator<Item = Option<(u8, &[u8])>> {
    let mut rest = Some(raw).filter(|r| !r.is_empty());
    std::iter::from_fn(move || {
        let raw = rest.take()?;
        let one = (|| {
            let len = usize::from(u16::from_be_bytes([*raw.get(1)?, *raw.get(2)?]));
            rest = Some(raw.get(3 + len..)?).filter(|r| !r.is_empty());
            Some((raw[0], &raw[3..3 + len]))
        })();
        Some(one)
    })
}

/// Whether every length in `raw`, the end of `header`, fits, and the checksum is right if there
/// is one.
pub(super) fn check(header: &[u8], raw: &[u8]) -> Result<(), ProxyError> {
    let mut at = header.len() - raw.len();
    for field in fields(raw) {
        let (kind, value) = field.ok_or(ProxyError::MalformedTlv)?;
        if kind == kind::CRC32C {
            let said = <[u8; 4]>::try_from(value).map_err(|_| ProxyError::MalformedTlv)?;
            // It is made as if the checksum itself were zero.
            let mut blank = header.to_vec();
            blank[at + 3..at + 7].fill(0);
            if crc32c(&blank) != u32::from_be_bytes(said) {
                return Err(ProxyError::WrongChecksum);
            }
        }
        at += 3 + value.len();
    }
    Ok(())
}

/// The fields of a header that was accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tlvs(Option<Rc<[u8]>>);

impl Tlvs {
    pub(super) fn checked(raw: &[u8]) -> Tlvs {
        Tlvs((!raw.is_empty()).then(|| raw.into()))
    }

    /// The first field of that type. Those on TLS are also found where they belong, inside of
    /// [`kind::SSL`].
    pub fn get(&self, kind: u8) -> Option<&[u8]> {
        let raw = self.0.as_deref()?;
        let find = |raw, kind| fields(raw).flatten().find(|(k, _)| *k == kind).map(|(_, value)| value);
        find(raw, kind).or_else(|| match kind {
            kind::SSL_VERSION..=kind::SSL_KEY_ALG => find(find(raw, kind::SSL)?.get(SSL_FIXED..)?, kind),
            _ => None,
        })
    }
}
