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

use std::borrow::Cow;

use crate::wire::{Parse, Reader, Step, Stop, outcome};

/// The content of a complete ClientHello that the fetches use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello<'a> {
    /// `legacy_version` of the hello: 0x0300 (SSL 3.0) to 0x0303 (TLS 1.2, and TLS 1.3 clients).
    pub legacy_version: u16,
    /// The first `host_name` of the `server_name` extension, if the client sent one.
    pub sni: Option<Cow<'a, [u8]>>,
    /// The data of the ALPN extension: the protocol name list (see [`alpn_names`]).
    pub alpn: Option<Cow<'a, [u8]>>,
    /// The client sent the elliptic curves extension (type 10), `req.ssl_ec_ext`.
    pub ec_ext: bool,
    /// The SessionTicket extension (type 35): the length of its data, when it is present.
    pub ticket_len: Option<usize>,
    /// The cipher suites the client offers, two bytes each (`req.ssl_cipherlist`).
    pub cipher_suites: Cow<'a, [u8]>,
    /// The supported groups list (`req.ssl_supported_groups`); `None` if the extension is absent
    /// or its list does not fit.
    pub supported_groups: Option<Cow<'a, [u8]>>,
    /// The signature algorithms list (`req.ssl_sigalgs`); `None` as for the groups.
    pub sigalgs: Option<Cow<'a, [u8]>>,
    /// The data of the key_share extension (type 51), read by [`keyshare_groups`].
    pub keyshare: Option<Cow<'a, [u8]>>,
    /// The extensions block as sent, without its length (`ssl_fc_extlist_bin` reads its types).
    pub extensions: Cow<'a, [u8]>,
    /// The point formats list (`ssl_fc_ecformats_bin`); `None` if absent or not fitting.
    pub ec_formats: Option<Cow<'a, [u8]>>,
    /// The supported versions list (`ssl_fc_supported_versions_bin`); `None` as for the formats.
    pub supported_versions: Option<Cow<'a, [u8]>>,
}

impl ClientHello<'_> {
    fn into_owned(self) -> ClientHello<'static> {
        let own = |c: Cow<'_, [u8]>| Cow::Owned(c.into_owned());
        ClientHello {
            legacy_version: self.legacy_version,
            sni: self.sni.map(own),
            alpn: self.alpn.map(own),
            ec_ext: self.ec_ext,
            ticket_len: self.ticket_len,
            cipher_suites: own(self.cipher_suites),
            supported_groups: self.supported_groups.map(own),
            sigalgs: self.sigalgs.map(own),
            keyshare: self.keyshare.map(own),
            extensions: own(self.extensions),
            ec_formats: self.ec_formats.map(own),
            supported_versions: self.supported_versions.map(own),
        }
    }
}

/// The extensions the fetches read, from one pass over the block.
#[derive(Debug, Default, Clone, Copy)]
struct Extensions<'a> {
    sni: Option<&'a [u8]>,
    alpn: Option<&'a [u8]>,
    ec_ext: bool,
    ticket_len: Option<usize>,
    supported_groups: Option<&'a [u8]>,
    sigalgs: Option<&'a [u8]>,
    keyshare: Option<&'a [u8]>,
    ec_formats: Option<&'a [u8]>,
    supported_versions: Option<&'a [u8]>,
}

/// Maximum length of a TLS record payload (RFC 8446 section 5.1, 2^14).
const MAX_RECORD: usize = 1 << 14;
/// Maximum reassembled handshake message size (4 full TLS records, matching `uniproxy-tls`).
const MAX_HELLO_MSG: usize = 4 * MAX_RECORD;
const CONTENT_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const EXT_ELLIPTIC_CURVES: u16 = 10;
const EXT_EC_POINT_FORMATS: u16 = 11;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_ALPN: u16 = 16;
const EXT_SESSION_TICKET: u16 = 35;
const EXT_KEY_SHARE: u16 = 51;
const EXT_SUPPORTED_VERSIONS: u16 = 43;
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

fn u24(bytes: &[u8]) -> usize {
    (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2])
}

fn read_record_header<'a>(r: &mut Reader<'a>) -> Step<usize> {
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
    Ok(record_len)
}

fn parse_hello(buf: &[u8]) -> Step<ClientHello<'_>> {
    let mut r = Reader::stream(buf);
    let record_len = read_record_header(&mut r)?;
    // The whole record must be here: the hello cannot be read from a cut record.
    let record = r.take(record_len)?;

    // Fast path: the entire ClientHello fits in one TLS record (no allocation).
    if record.len() >= 4 {
        if record[0] != HANDSHAKE_CLIENT_HELLO {
            return Err(Stop::Invalid);
        }
        let total = 4 + u24(&record[1..4]);
        if total > MAX_HELLO_MSG || record.len() > total {
            return Err(Stop::Invalid);
        }
        if record.len() == total {
            return parse_hello_body(&record[4..]);
        }
    }

    // Slow path (RFC 8446 section 5.1): a ClientHello fragmented across consecutive
    // handshake records is reassembled up to MAX_HELLO_MSG.
    let mut assembled = Vec::with_capacity(record.len());
    assembled.extend_from_slice(record);
    loop {
        if assembled.len() >= 4 {
            if assembled[0] != HANDSHAKE_CLIENT_HELLO {
                return Err(Stop::Invalid);
            }
            let total = 4 + u24(&assembled[1..4]);
            if total > MAX_HELLO_MSG || assembled.len() > total {
                return Err(Stop::Invalid);
            }
            if assembled.len() == total {
                return Ok(parse_hello_body(&assembled[4..])?.into_owned());
            }
        }
        let next_len = read_record_header(&mut r)?;
        if assembled.len() + next_len > MAX_HELLO_MSG {
            return Err(Stop::Invalid);
        }
        if assembled.len() >= 4 {
            let total = 4 + u24(&assembled[1..4]);
            if assembled.len() + next_len > total {
                return Err(Stop::Invalid);
            }
        }
        let next = r.take(next_len)?;
        assembled.extend_from_slice(next);
    }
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
    let cipher_suites = r.take(suites_len)?;
    let methods_len = usize::from(r.u8()?);
    if methods_len == 0 {
        return Err(Stop::Invalid);
    }
    r.take(methods_len)?;
    // SSL 3.0 and TLS 1.0-1.2 clients may omit the extensions altogether.
    let (ext, block) = if r.is_empty() {
        (Extensions::default(), &[][..])
    } else {
        let ext_len = usize::from(r.u16()?);
        if ext_len != r.remaining() {
            return Err(Stop::Invalid);
        }
        let block = r.take(ext_len)?;
        (parse_extensions(block)?, block)
    };
    Ok(ClientHello {
        legacy_version,
        sni: ext.sni.map(Cow::Borrowed),
        alpn: ext.alpn.map(Cow::Borrowed),
        ec_ext: ext.ec_ext,
        ticket_len: ext.ticket_len,
        cipher_suites: Cow::Borrowed(cipher_suites),
        supported_groups: ext.supported_groups.map(Cow::Borrowed),
        sigalgs: ext.sigalgs.map(Cow::Borrowed),
        keyshare: ext.keyshare.map(Cow::Borrowed),
        extensions: Cow::Borrowed(block),
        ec_formats: ext.ec_formats.map(Cow::Borrowed),
        supported_versions: ext.supported_versions.map(Cow::Borrowed),
    })
}

/// The types of the extensions that have come. No type may come twice (RFC 8446 section 4.2): who reads the first one
/// and who reads the last one would not see the same hello.
#[derive(Default)]
struct Seen {
    /// Those below 64, among them all that are read here.
    low: u64,
    /// The first of the others: clients send a few.
    high: [u16; 16],
    highs: usize,
}

impl Seen {
    /// False: there was one of this type.
    fn add(&mut self, ext_type: u16) -> bool {
        if ext_type < 64 {
            let bit = 1u64 << ext_type;
            let is_new = self.low & bit == 0;
            self.low |= bit;
            return is_new;
        }
        let kept = self.highs.min(self.high.len());
        let is_new = !self.high[..kept].contains(&ext_type);
        if let Some(place) = self.high.get_mut(self.highs) {
            *place = ext_type;
        }
        self.highs += 1;
        is_new
    }

    /// Whether there were more of them than it has looked at.
    fn has_missed_some(&self) -> bool {
        self.highs > self.high.len()
    }
}

/// Whether a block that has been read has no type twice, however many there are.
fn all_differ(block: &[u8]) -> Step<bool> {
    let (mut r, mut types) = (Reader::frame(block), Vec::new());
    while !r.is_empty() {
        types.push(r.u16()?);
        let len = usize::from(r.u16()?);
        r.take(len)?;
    }
    types.sort_unstable();
    Ok(types.is_sorted_by(|a, b| a < b))
}

fn parse_extensions(block: &[u8]) -> Step<Extensions<'_>> {
    let mut r = Reader::frame(block);
    let mut ext = Extensions::default();
    let mut seen = Seen::default();
    while !r.is_empty() {
        let ext_type = r.u16()?;
        let ext_len = usize::from(r.u16()?);
        let data = r.take(ext_len)?;
        if !seen.add(ext_type) {
            return Err(Stop::Invalid);
        }
        match ext_type {
            EXT_SERVER_NAME => ext.sni = parse_server_name(data)?,
            EXT_ALPN => ext.alpn = Some(data),
            EXT_ELLIPTIC_CURVES => {
                ext.ec_ext = true;
                ext.supported_groups = list16(data);
            }
            EXT_SIGNATURE_ALGORITHMS => ext.sigalgs = list16(data),
            EXT_KEY_SHARE => ext.keyshare = Some(data),
            EXT_EC_POINT_FORMATS => ext.ec_formats = list8(data),
            EXT_SUPPORTED_VERSIONS => ext.supported_versions = list8(data),
            EXT_SESSION_TICKET => ext.ticket_len = Some(data.len()),
            _ => {}
        }
    }
    if seen.has_missed_some() && !all_differ(block)? {
        return Err(Stop::Invalid);
    }
    Ok(ext)
}

/// The list of an extension whose data is a 2-byte length and the list, as the supported groups
/// and the signature algorithms are. A list that does not fit is `None`: the fetch has no value,
/// and the other fetches of the hello still work (HAProxy does the same).
fn list16(data: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_be_bytes([*data.first()?, *data.get(1)?]));
    if len < 2 || len > data.len() - 2 {
        return None;
    }
    data.get(2..2 + len)
}

/// The list of an extension whose data is a 1-byte length and the list (point formats, versions).
fn list8(data: &[u8]) -> Option<&[u8]> {
    let len = usize::from(*data.first()?);
    data.get(1..1 + len)
}

/// The group ids of a key_share extension (RFC 8446 section 4.2.8): per entry a 2-byte group, a
/// 2-byte key length and the key. The groups come out in order, two bytes each, as
/// `req.ssl_keyshare_groups` gives them. An entry that runs past the list gives `None`.
pub fn keyshare_groups(data: &[u8]) -> Option<Vec<u8>> {
    let list = list16(data)?;
    if list.len() < 4 {
        return None;
    }
    let mut out = Vec::with_capacity(list.len() / 2);
    let mut rest = list;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return None;
        }
        let key_len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let entry = rest.get(..4 + key_len)?;
        out.extend_from_slice(&entry[..2]);
        rest = &rest[4 + key_len..];
    }
    Some(out)
}

/// The protocol names of an ALPN extension's data, in the order the client sent them (RFC 7301
/// section 3.1). Names with a zero byte are skipped, as HAProxy's `req.ssl_alpn` does. A list
/// that runs past the data ends the iteration: nothing after the bad length is given.
pub fn alpn_names(data: &[u8]) -> AlpnNames<'_> {
    let rest = match data.get(..2) {
        Some(len) => {
            let n = usize::from(u16::from_be_bytes([len[0], len[1]]));
            data.get(2..2 + n).unwrap_or(&[])
        }
        None => &[],
    };
    AlpnNames { rest }
}

/// The names of [`alpn_names`].
pub struct AlpnNames<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for AlpnNames<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            let (&len, after) = self.rest.split_first()?;
            let Some(name) = after.get(..usize::from(len)) else {
                self.rest = &[];
                return None;
            };
            self.rest = &after[usize::from(len)..];
            if !name.contains(&0) {
                return Some(name);
            }
        }
    }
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
            // A DNS name: printable ASCII, no spaces or control bytes.
            if seen_host || name_len == 0 || !name.iter().all(|b| (0x21..=0x7e).contains(b)) {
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
    let mut rec_rem = read_record_header(&mut r)?;
    // Reassemble the 4-byte handshake header (type + 24-bit length), even if split across records.
    let mut hdr = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        if rec_rem == 0 {
            rec_rem = read_record_header(&mut r)?;
        }
        let take = (4 - got).min(rec_rem);
        hdr[got..got + take].copy_from_slice(r.take(take)?);
        got += take;
        rec_rem -= take;
    }
    let msg_type = hdr[0];
    let hs_len = u24(&hdr[1..4]);
    if hs_len + 4 > MAX_HELLO_MSG {
        return Err(Stop::Invalid);
    }
    // HAProxy waits for the whole handshake message before reporting its type.
    let mut need = hs_len;
    let in_cur = need.min(rec_rem);
    r.take(in_cur)?;
    need -= in_cur;
    while need > 0 {
        let next_len = read_record_header(&mut r)?;
        let take = need.min(next_len);
        r.take(take)?;
        need -= take;
    }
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

    #[test]
    fn handshake_type_refuses_length_beyond_its_record() {
        // Record length 4 cannot hold a 6-byte handshake body; it is invalid immediately, not partial.
        let buf = [0x16, 3, 3, 0, 4, 1, 0, 0, 6, 0, 0, 0, 0, 0, 0];
        assert_eq!(handshake_type(&buf), Parse::Invalid);
    }
}
