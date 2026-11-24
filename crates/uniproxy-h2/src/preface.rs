//! Client connection preface (RFC 9113 section 3.4).

use crate::error::{ErrorCode, H2Error};

pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Checks the start of a connection against the client preface.
///
/// `Ok(Some(24))`: the preface is complete. `Ok(None)`: `buf` is a proper prefix
/// of the preface, so more bytes are needed. `Err`: the bytes diverge from the
/// preface, which is a connection error of type PROTOCOL_ERROR. The mismatch is
/// reported as soon as it is seen, not after 24 bytes.
pub fn check_client_preface(buf: &[u8]) -> Result<Option<usize>, H2Error> {
    let n = buf.len().min(CLIENT_PREFACE.len());
    if buf[..n] != CLIENT_PREFACE[..n] {
        return Err(H2Error::connection(ErrorCode::PROTOCOL_ERROR));
    }
    Ok((n == CLIENT_PREFACE.len()).then_some(CLIENT_PREFACE.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_preface_is_accepted_with_length() {
        assert_eq!(check_client_preface(CLIENT_PREFACE), Ok(Some(24)));
        let mut more = CLIENT_PREFACE.to_vec();
        more.extend_from_slice(b"\0\0\0\x04\0\0\0\0\0");
        assert_eq!(check_client_preface(&more), Ok(Some(24)));
    }

    #[test]
    fn proper_prefixes_need_more_bytes() {
        for n in 0..24 {
            assert_eq!(
                check_client_preface(&CLIENT_PREFACE[..n]),
                Ok(None),
                "prefix {n}"
            );
        }
    }

    #[test]
    fn divergence_is_reported_immediately_as_connection_protocol_error() {
        let e = check_client_preface(b"GET / HTTP/1.1\r\n").unwrap_err();
        assert_eq!(e, H2Error::connection(ErrorCode::PROTOCOL_ERROR));
        let mut bad = CLIENT_PREFACE.to_vec();
        bad[23] = b'X';
        assert!(check_client_preface(&bad).is_err());
    }
}
