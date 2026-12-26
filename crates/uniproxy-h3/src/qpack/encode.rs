//! Field section encoder (RFC 9204 section 4.5). Nothing is inserted into the dynamic table, so
//! a field section has the prefix `0, 0` and only static and literal representations.

use uniproxy_h2::headers::is_secret;
use uniproxy_h2::hpack::coding;

use super::static_table::{Found, find};

/// Appends the encoded field section for `fields` to `out`.
pub(crate) fn encode_section<'a, I>(fields: I, out: &mut Vec<u8>)
where
    I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
{
    // Required Insert Count 0 (8-bit prefix), sign 0 and Delta Base 0 (7-bit prefix).
    out.extend_from_slice(&[0, 0]);
    for (name, value) in fields {
        // The N bit: nobody on the way may index it (RFC 9204 section 7.1.3).
        let never = is_secret(name);
        match find(name, value) {
            // 1 1 index: static, indexed (4.5.2).
            Found::Pair(i) => coding::encode_int(out, 0xc0, 6, i),
            // 0 1 N T=1 index: static name reference (4.5.4).
            Found::Name(i) => {
                coding::encode_int(out, if never { 0x70 } else { 0x50 }, 4, i);
                encode_string(out, value, 7, 0);
            }
            // 0 0 1 N H name (4.5.6).
            Found::Miss => {
                encode_string(out, name, 3, if never { 0x30 } else { 0x20 });
                encode_string(out, value, 7, 0);
            }
        }
    }
}

/// A string literal (RFC 7541 section 5.2 as used by RFC 9204 section 4.1.2). `pattern` holds
/// the bits above the H flag and the prefix integer, which are set here.
fn encode_string(out: &mut Vec<u8>, s: &[u8], prefix: u8, pattern: u8) {
    let huffman_len = coding::huffman_encoded_len(s);
    let h_bit = 1u8 << prefix;
    if huffman_len < s.len() {
        coding::encode_int(out, pattern | h_bit, prefix, huffman_len);
        coding::huffman_encode(s, out);
    } else {
        coding::encode_int(out, pattern, prefix, s.len());
        out.extend_from_slice(s);
    }
}
