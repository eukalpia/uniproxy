#![no_main]

//! Strict base64 and RFC 7617 Basic credential parsing: every input that decodes must
//! re-encode to the exact same canonical bytes, and every accepted credential must parse
//! back identically without NUL bytes or empty usernames.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use uniproxy_auth::{Userlist, fuzz_decode_b64, parse_basic};

fn encode_b64(input: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(char::from(A[((n >> 18) & 63) as usize]));
        out.push(char::from(A[((n >> 12) & 63) as usize]));
        out.push(if chunk.len() > 1 { char::from(A[((n >> 6) & 63) as usize]) } else { '=' });
        out.push(if chunk.len() > 2 { char::from(A[(n & 63) as usize]) } else { '=' });
    }
    out
}

fn list() -> &'static Userlist {
    static LIST: OnceLock<Userlist> = OnceLock::new();
    LIST.get_or_init(|| Userlist::parse(["user alice insecure-password secret"]).expect("valid list"))
}

fuzz_target!(|data: &[u8]| {
    if let Some(decoded) = fuzz_decode_b64(data) {
        assert!(decoded.len() <= 4096);
        let encoded = encode_b64(&decoded);
        assert_eq!(encoded.as_bytes(), data, "canonical base64 must round-trip byte-for-byte");
        assert_eq!(fuzz_decode_b64(encoded.as_bytes()).as_deref(), Some(decoded.as_slice()));
    }

    if let Ok(creds) = parse_basic(data) {
        assert!(!creds.user().is_empty());
        assert!(!creds.user().contains(&b':'));
        assert!(!creds.user().contains(&0) && !creds.password().contains(&0));
        assert!(creds.user().len() + 1 + creds.password().len() <= 4096);

        let mut pair = Vec::with_capacity(creds.user().len() + 1 + creds.password().len());
        pair.extend_from_slice(creds.user());
        pair.push(b':');
        pair.extend_from_slice(creds.password());
        let header = format!("Basic {}", encode_b64(&pair));
        assert_eq!(parse_basic(header.as_bytes()), Ok(creds));
    }

    let _ = list().check_cached(Some(data));
});
