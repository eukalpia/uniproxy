#![no_main]

//! Session ticket keys and AEAD sealing/opening: a sealed ticket opens only under the same
//! client-auth rules and unmodified bytes, and arbitrary bytes never panic decryption.

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use uniproxy_tls::{TicketKeys, fuzz};

fn fixed_keys() -> &'static Arc<TicketKeys> {
    static KEYS: OnceLock<Arc<TicketKeys>> = OnceLock::new();
    KEYS.get_or_init(|| {
        // Three distinct 48-byte keys encoded in standard base64 (64 chars each).
        let text = concat!(
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\n",
            "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC\n",
            "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD\n",
        );
        Arc::new(TicketKeys::parse(text).expect("valid ticket keys"))
    })
}

fuzz_target!(|data: &[u8]| {
    let payload = &data[..data.len().min(4096)];
    let (same, other, tampered, _) = fuzz::ticket_roundtrip(fixed_keys(), payload, b"ca-a", b"ca-b", data);
    assert_eq!(same.as_deref(), Some(payload), "ticket sealed and opened under same rules must round-trip");
    assert!(other.is_none(), "ticket must not open under different client-auth rules");
    assert!(tampered.is_none(), "tampered ticket must fail AEAD verification");

    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(parsed) = TicketKeys::parse(text)
    {
        let keys = Arc::new(parsed);
        let (same, other, tampered, _) = fuzz::ticket_roundtrip(&keys, b"session", b"ca-1", b"ca-2", data);
        assert_eq!(same.as_deref(), Some(&b"session"[..]));
        assert!(other.is_none());
        assert!(tampered.is_none());
    }
});
