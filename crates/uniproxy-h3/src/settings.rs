//! SETTINGS (RFC 9114 section 7.2.4, RFC 9204 section 5, RFC 9220 section 3): our payload and
//! the checks of the peer's.

use crate::config::Settings;
use crate::error::ErrorCode;
use crate::varint;

pub(crate) const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub(crate) const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
pub(crate) const QPACK_BLOCKED_STREAMS: u64 = 0x07;
pub(crate) const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;

/// Settings identifiers that are reserved because of HTTP/2 (RFC 9114 section 11.2.2).
fn is_reserved_from_h2(id: u64) -> bool {
    matches!(id, 0x00 | 0x02..=0x05)
}

/// The largest SETTINGS payload we collect. A real one has a few settings of a few bytes.
/// A longer one is refused before it is stored (H3_EXCESSIVE_LOAD).
pub(crate) const MAX_PAYLOAD: usize = 1024;

/// What we learn from the peer's SETTINGS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Peer {
    /// The peer's SETTINGS_MAX_FIELD_SECTION_SIZE, if it sent one.
    pub(crate) max_field_section_size: Option<u64>,
    /// The peer enables extended CONNECT.
    pub(crate) connect_protocol: bool,
}

/// Parses a complete SETTINGS payload. The values of QPACK settings are not used: we never
/// insert into a dynamic table, so the peer's capacity or blocked-streams limits cannot
/// matter to us.
pub(crate) fn parse(payload: &[u8]) -> Result<Peer, (ErrorCode, &'static str)> {
    let mut peer = Peer::default();
    let mut ids: Vec<u64> = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let (id, used) = varint::decode(rest)
            .ok_or((ErrorCode::H3_FRAME_ERROR, "SETTINGS payload is cut"))?;
        rest = &rest[used..];
        let (value, used) = varint::decode(rest)
            .ok_or((ErrorCode::H3_FRAME_ERROR, "SETTINGS payload is cut"))?;
        rest = &rest[used..];
        if is_reserved_from_h2(id) {
            return Err((ErrorCode::H3_SETTINGS_ERROR, "reserved HTTP/2 setting"));
        }
        ids.push(id);
        match id {
            MAX_FIELD_SECTION_SIZE => peer.max_field_section_size = Some(value),
            ENABLE_CONNECT_PROTOCOL => match value {
                0 => {}
                1 => peer.connect_protocol = true,
                _ => return Err((ErrorCode::H3_SETTINGS_ERROR, "ENABLE_CONNECT_PROTOCOL above 1")),
            },
            _ => {}
        }
    }
    // RFC 9114 section 7.2.4: the same identifier must not occur twice. Ids are sorted in a
    // vector bounded by MAX_PAYLOAD, so this costs a few hundred bytes at most.
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return Err((ErrorCode::H3_SETTINGS_ERROR, "duplicate setting"));
    }
    Ok(peer)
}

/// Appends our SETTINGS payload (not the frame header).
///
/// The QPACK capacity and blocked streams are sent as 0 because we use no dynamic table. One
/// reserved identifier is sent as well (RFC 9114 section 7.2.4.1: a grease value, so that the
/// peer keeps ignoring unknown settings).
pub(crate) fn encode_payload(cfg: &Settings, server: bool, out: &mut Vec<u8>) {
    let mut put = |id: u64, value: u64| {
        varint::encode(out, id);
        varint::encode(out, value);
    };
    put(QPACK_MAX_TABLE_CAPACITY, 0);
    put(QPACK_BLOCKED_STREAMS, 0);
    put(MAX_FIELD_SECTION_SIZE, cfg.max_field_section_size.min(varint::MAX));
    if server && cfg.connect_protocol {
        put(ENABLE_CONNECT_PROTOCOL, 1);
    }
    put(0x21, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(out: &mut Vec<u8>, id: u64, value: u64) {
        varint::encode(out, id);
        varint::encode(out, value);
    }

    #[test]
    fn our_payload_parses_back() {
        let cfg = Settings {
            connect_protocol: true,
            ..Settings::default()
        };
        let mut payload = Vec::new();
        encode_payload(&cfg, true, &mut payload);
        let peer = parse(&payload).expect("valid");
        assert_eq!(peer.max_field_section_size, Some(cfg.max_field_section_size));
        assert!(peer.connect_protocol);
    }

    #[test]
    fn a_duplicate_is_a_settings_error() {
        let mut p = Vec::new();
        pair(&mut p, 0x06, 1);
        pair(&mut p, 0x06, 2);
        assert_eq!(parse(&p).unwrap_err().0, ErrorCode::H3_SETTINGS_ERROR);
    }

    #[test]
    fn a_duplicate_unknown_identifier_is_also_an_error() {
        let mut p = Vec::new();
        pair(&mut p, 0x21, 1);
        pair(&mut p, 0x21, 2);
        assert_eq!(parse(&p).unwrap_err().0, ErrorCode::H3_SETTINGS_ERROR);
    }

    #[test]
    fn reserved_http2_identifiers_are_errors() {
        for id in [0x00, 0x02, 0x03, 0x04, 0x05] {
            let mut p = Vec::new();
            pair(&mut p, id, 0);
            assert_eq!(parse(&p).unwrap_err().0, ErrorCode::H3_SETTINGS_ERROR, "id {id:#x}");
        }
    }

    #[test]
    fn connect_protocol_is_zero_or_one() {
        let mut p = Vec::new();
        pair(&mut p, ENABLE_CONNECT_PROTOCOL, 2);
        assert_eq!(parse(&p).unwrap_err().0, ErrorCode::H3_SETTINGS_ERROR);
        let mut p = Vec::new();
        pair(&mut p, ENABLE_CONNECT_PROTOCOL, 0);
        assert!(!parse(&p).unwrap().connect_protocol);
    }

    #[test]
    fn a_cut_pair_is_a_frame_error() {
        let mut p = Vec::new();
        varint::encode(&mut p, 0x06);
        assert_eq!(parse(&p).unwrap_err().0, ErrorCode::H3_FRAME_ERROR);
    }
}
