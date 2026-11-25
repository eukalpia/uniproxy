//! Byte builders for TLS records and RDP connection requests, used by the parser tests.
//!
//! Layouts follow the RFCs: the record layer (RFC 8446 section 5.1, with the TLS 1.0-1.2
//! framing of RFC 5246 section 6.2.1), the handshake header and ClientHello (RFC 8446
//! section 4.1.2), the `server_name` extension (RFC 6066 section 3) and `supported_versions`
//! (RFC 8446 section 4.2.1). RDP framing is TPKT (RFC 1006) and X.224 (ITU-T X.224, class 0
//! connection request), with the `Cookie: ` line of MS-RDPBCGR 2.2.1.1.1.
#![allow(dead_code)]

/// `server_name` (type 0) with one `host_name` entry (RFC 6066 section 3).
pub fn sni_extension(name: &[u8]) -> (u16, Vec<u8>) {
    let mut entry = vec![0u8]; // name_type: host_name
    entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
    entry.extend_from_slice(name);
    let mut data = (entry.len() as u16).to_be_bytes().to_vec(); // server_name_list length
    data.extend_from_slice(&entry);
    (0, data)
}

/// `supported_versions` in a ClientHello: a one-byte list length, then 16-bit versions.
pub fn supported_versions_extension(versions: &[u16]) -> (u16, Vec<u8>) {
    let mut data = vec![(versions.len() * 2) as u8];
    for v in versions {
        data.extend_from_slice(&v.to_be_bytes());
    }
    (43, data)
}

/// An extensions block: a 16-bit total length, then `type, length, data` triples.
pub fn extensions_block(list: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (t, d) in list {
        body.extend_from_slice(&t.to_be_bytes());
        body.extend_from_slice(&(d.len() as u16).to_be_bytes());
        body.extend_from_slice(d);
    }
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

/// ClientHello body (RFC 8446 section 4.1.2). `extensions` is appended as given, so `None`
/// produces a hello without the extensions block (valid for SSL 3.0 and TLS 1.0-1.2 only).
pub fn client_hello_body(
    legacy_version: u16,
    session_id: &[u8],
    cipher_suites: &[u8],
    extensions: Option<&[u8]>,
) -> Vec<u8> {
    let mut b = legacy_version.to_be_bytes().to_vec();
    b.extend_from_slice(&[0x5a; 32]); // random
    b.push(session_id.len() as u8);
    b.extend_from_slice(session_id);
    b.extend_from_slice(&(cipher_suites.len() as u16).to_be_bytes());
    b.extend_from_slice(cipher_suites);
    b.extend_from_slice(&[1, 0]); // compression_methods: null only
    if let Some(e) = extensions {
        b.extend_from_slice(e);
    }
    b
}

/// Wraps a handshake message in a record: content type 22, record version, 16-bit length,
/// then `msg_type` and the 24-bit handshake length (RFC 8446 section 4).
pub fn handshake_record(record_version: u16, msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut hs = vec![msg_type];
    let len = body.len() as u32;
    hs.extend_from_slice(&len.to_be_bytes()[1..]);
    hs.extend_from_slice(body);
    let mut rec = vec![22];
    rec.extend_from_slice(&record_version.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// A complete TLS 1.2 style ClientHello with a `server_name` extension (or without one).
pub fn client_hello(sni: Option<&[u8]>) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(name) = sni {
        exts.push(sni_extension(name));
    }
    let block = extensions_block(&exts);
    let body = client_hello_body(0x0303, &[], &[0x13, 0x01, 0xc0, 0x2f], Some(&block));
    handshake_record(0x0301, 1, &body)
}

/// Writes a 16-bit big-endian value.
pub fn be16(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

/// An RDP connection request: TPKT (version 3, length), X.224 CR TPDU (LI, code 0xE0,
/// destination and source references, class), then `variable` as the variable part.
pub fn rdp_request(variable: &[u8]) -> Vec<u8> {
    let li = 6 + variable.len();
    let total = 4 + 1 + li;
    let mut out = vec![3, 0];
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.push(li as u8);
    out.push(0xe0);
    out.extend_from_slice(&[0, 0, 0, 0, 0]); // dst-ref, src-ref, class 0
    out.extend_from_slice(variable);
    out
}

/// Decodes a lowercase or uppercase hex string with no separators. Panics on bad input.
pub fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}
