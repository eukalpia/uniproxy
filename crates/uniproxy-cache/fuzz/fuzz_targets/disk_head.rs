#![no_main]

//! The head of a file of the disk cache: whatever is in the file, reading it ends well, and what is read
//! is what would be written. The same for the name of a file.

use libfuzzer_sys::fuzz_target;
use uniproxy_cache::disk::{Head, name_again};

fuzz_target!(|data: &[u8]| {
    if let Some(again) = name_again(data) {
        assert_eq!(again.as_bytes(), data);
    }
    check(data);
    // The fuzzer finds no checksum: a head around the same bytes, with the right length and checksum, gets
    // it past that.
    let mut sealed = b"UPcache\n\x02\0\0\0".to_vec();
    let Ok(len) = u32::try_from(16 + data.len() + 32) else { return };
    sealed.extend_from_slice(&len.to_le_bytes());
    sealed.extend_from_slice(data);
    let sum = blake3::hash(&sealed);
    sealed.extend_from_slice(sum.as_bytes());
    check(&sealed);
});

fn check(bytes: &[u8]) {
    let Some(head) = Head::decode(bytes) else { return };
    let again = head.encode().expect("what was read is not too long");
    assert_eq!(again.len(), head.size());
    assert_eq!(bytes[..again.len()], again);
    // Nothing in it ends a line of the answer that is made of it.
    for field in &head.headers {
        assert!(!field.name.is_empty() && !field.name.contains(&b':'));
        assert!(![&field.name, &field.value].iter().any(|part| part.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))));
    }
    assert!(head.kept_until() >= head.response_time && head.life.fresh <= head.life.kept);
}
