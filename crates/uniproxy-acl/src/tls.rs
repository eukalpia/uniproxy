//! TLS ClientHello parsing for the `req.ssl_*` fetches (configuration.txt 7.3.5).
//!
//! Layouts: the record layer (RFC 8446 section 5.1; TLS 1.0-1.2 framing in RFC 5246 section 6.2.1),
//! the handshake header and ClientHello (RFC 8446 section 4.1.2, with the TLS 1.0-1.2 field
//! sizes of RFC 5246 section 7.4.1.2), the `server_name` extension (RFC 6066 section 3).
//!
//! Strictness: every length is checked against the bytes present, the record length is capped at
//! 2^14 (RFC 8446 section 5.1), and a malformed field makes the hello [`Parse::Invalid`]. Only
//! the first ClientHello of the stream is read, and SSLv2-compatible hellos are not parsed. The
//! parser never panics: every read goes through [`Reader`](crate::wire).

use crate::wire::{Parse, Reader, Step, Stop, outcome};

/// The content of a complete ClientHello that the fetches use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHello<'a> {
    /// `legacy_version` of the hello: 0x0300 (SSL 3.0) to 0x0303 (TLS 1.2, and TLS 1.3 clients).
    pub legacy_version: u16,
    /// The first `host_name` of the `server_name` extension, if the client sent one.
    pub sni: Option<&'a [u8]>,
}

/// Maximum length of a TLS record payload (RFC 8446 section 5.1, 2^14).
const MAX_RECORD: usize = 1 << 14;
const CONTENT_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const NAME_HOST: u8 = 0;

/// Parses a ClientHello at the start of `buf`.
pub fn client_hello(buf: &[u8]) -> Parse<ClientHello<'_>> {
    outcome(parse_hello(buf))
}

/// The handshake message type at the start of `buf` (1 for a ClientHello), as HAProxy's
/// `req.ssl_hello_type` reads it: the record and the whole handshake message must be present,
/// and the record must be a handshake record of SSL 3.0 or later.
pub fn handshake_type(buf: &[u8]) -> Parse<u8> {
    outcome(parse_hello_type(buf))
}

fn parse_hello(buf: &[u8]) -> Step<ClientHello<'_>> {
    let mut r = Reader::stream(buf);
    if r.u8()? != CONTENT_HANDSHAKE {
        return Err(Stop::Invalid);
    }
    if r.u8()? != 3 {
        return Err(Stop::Invalid);
    }
    let _minor = r.u8()?;
    let record_len = usize::from(r.u16()?);
    if !(1..=MAX_RECORD).contains(&record_len) {
        return Err(Stop::Invalid);
    }
    // The whole record must be here: the hello cannot be read from a cut record.
    let record = r.take(record_len)?;

    let mut body = Reader::frame(record);
    if body.u8()? != HANDSHAKE_CLIENT_HELLO {
        return Err(Stop::Invalid);
    }
    let hs_len = body.u24()?;
    // One handshake message fills the record. A hello spread over records is not read.
    if hs_len + 4 != record_len {
        return Err(Stop::Invalid);
    }
    let hello = body.take(hs_len)?;
    parse_hello_body(hello)
}

fn parse_hello_body(hello: &[u8]) -> Step<ClientHello<'_>> {
    let mut r = Reader::frame(hello);
    let legacy_version = r.u16()?;
    if !(0x0300..=0x0303).contains(&legacy_version) {
        return Err(Stop::Invalid);
    }
    r.take(32)?; // random
    let session_id_len = usize::from(r.u8()?);
    if session_id_len > 32 {
        return Err(Stop::Invalid);
    }
    r.take(session_id_len)?;
    let suites_len = usize::from(r.u16()?);
    if suites_len == 0 || !suites_len.is_multiple_of(2) {
        return Err(Stop::Invalid);
    }
    r.take(suites_len)?;
    let methods_len = usize::from(r.u8()?);
    if methods_len == 0 {
        return Err(Stop::Invalid);
    }
    r.take(methods_len)?;
    if r.is_empty() {
        // SSL 3.0 and TLS 1.0-1.2 clients may omit the extensions altogether.
        return Ok(ClientHello {
            legacy_version,
            sni: None,
        });
    }
    let ext_len = usize::from(r.u16()?);
    if ext_len != r.remaining() {
        return Err(Stop::Invalid);
    }
    let block = r.take(ext_len)?;
    let sni = parse_extensions(block)?;
    Ok(ClientHello {
        legacy_version,
        sni,
    })
}

fn parse_extensions(block: &[u8]) -> Step<Option<&[u8]>> {
    let mut r = Reader::frame(block);
    let mut sni = None;
    let mut seen_sni = false;
    while !r.is_empty() {
        let ext_type = r.u16()?;
        let ext_len = usize::from(r.u16()?);
        let data = r.take(ext_len)?;
        if ext_type == EXT_SERVER_NAME {
            // RFC 8446 section 4.2: an extension appears at most once in a hello.
            if seen_sni {
                return Err(Stop::Invalid);
            }
            seen_sni = true;
            sni = parse_server_name(data)?;
        }
    }
    Ok(sni)
}

/// `ServerNameList` (RFC 6066 section 3): the first `host_name`. Each name type appears at most
/// once, and a host name is non-empty ASCII.
fn parse_server_name(data: &[u8]) -> Step<Option<&[u8]>> {
    let mut r = Reader::frame(data);
    let list_len = usize::from(r.u16()?);
    if list_len != r.remaining() {
        return Err(Stop::Invalid);
    }
    let mut host = None;
    let mut seen_host = false;
    while !r.is_empty() {
        let name_type = r.u8()?;
        let name_len = usize::from(r.u16()?);
        let name = r.take(name_len)?;
        if name_type == NAME_HOST {
            if seen_host || name_len == 0 || !name.is_ascii() {
                return Err(Stop::Invalid);
            }
            seen_host = true;
            host = Some(name);
        }
    }
    Ok(host)
}

fn parse_hello_type(buf: &[u8]) -> Step<u8> {
    let mut r = Reader::stream(buf);
    if r.u8()? != CONTENT_HANDSHAKE {
        return Err(Stop::Invalid);
    }
    if r.u8()? != 3 {
        return Err(Stop::Invalid);
    }
    let _minor = r.u8()?;
    let record_len = usize::from(r.u16()?);
    if !(4..=MAX_RECORD).contains(&record_len) {
        return Err(Stop::Invalid);
    }
    let msg_type = r.u8()?;
    let hs_len = r.u24()?;
    // HAProxy waits for the whole handshake message before it reports its type.
    r.take(hs_len)?;
    Ok(msg_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_longer_than_the_cap_is_rejected_from_its_header() {
        assert_eq!(client_hello(&[0x16, 3, 3, 0x40, 0x01]), Parse::Invalid);
    }

    #[test]
    fn the_type_needs_the_whole_message() {
        // Record of 4 + 6 bytes, handshake length 6: type and length are here, the body is not.
        let buf = [0x16, 3, 3, 0, 10, 1, 0, 0, 6];
        assert_eq!(handshake_type(&buf), Parse::Partial);
        let buf = [0x16, 3, 3, 0, 10, 1, 0, 0, 6, 0, 0, 0, 0, 0, 0];
        assert_eq!(handshake_type(&buf), Parse::Complete(1));
    }
}
