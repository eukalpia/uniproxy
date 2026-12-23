//! The keys of the WebSocket handshake (RFC 6455 4.2.2). HTTP/2 has none (RFC 8441 5), so where a
//! client speaks HTTP/2 and its server HTTP/1.1, the proxy makes the key and checks the answer.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::digest;

/// What a server shows that it has understood a key: it cannot be a cached answer, nor one of a
/// server that knows nothing of WebSocket.
pub(crate) fn accept_of(key: &str) -> String {
    let seen = [key.as_bytes(), b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"].concat();
    STANDARD.encode(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, &seen))
}

pub(crate) fn new_key() -> String {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).expect("the system gives random numbers");
    STANDARD.encode(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_of_the_rfc() {
        assert_eq!(accept_of("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn every_key_is_another_one() {
        let (a, b) = (new_key(), new_key());
        assert_eq!((a.len(), b.len()), (24, 24));
        assert_ne!(a, b);
    }
}
