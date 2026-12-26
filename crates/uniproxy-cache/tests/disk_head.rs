//! The head of a file and its name, read from anything (as the fuzz target `disk_head` does).

use proptest::collection::vec;
use proptest::prelude::*;
use uniproxy_cache::{Header, Life, Validators};
use uniproxy_cache::disk::{Head, name_again};

fn check(bytes: &[u8]) -> Option<Head> {
    let head = Head::decode(bytes)?;
    let again = head.encode().expect("what was read is not too long");
    assert_eq!(again.len(), head.size());
    assert_eq!(bytes[..again.len()], again);
    for field in &head.headers {
        assert!(!field.name.is_empty() && !field.name.contains(&b':'));
        assert!(![&field.name, &field.value].iter().any(|part| part.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))));
    }
    assert!(head.kept_until() >= head.response_time && head.life.fresh <= head.life.kept);
    Some(head)
}

fn sealed(data: &[u8]) -> Vec<u8> {
    let mut sealed = b"UPcache\n\x02\0\0\0".to_vec();
    sealed.extend_from_slice(&u32::try_from(16 + data.len() + 32).unwrap().to_le_bytes());
    sealed.extend_from_slice(data);
    let sum = blake3::hash(&sealed);
    sealed.extend_from_slice(sum.as_bytes());
    sealed
}

fn head() -> impl Strategy<Value = Head> {
    let headers = vec(("[a-z][a-z0-9-]{0,12}", "[ -~]{0,30}"), 0..6);
    let lives = (1u64..1 << 40, 0u64..1 << 40, 0u64..1 << 40, 0u64..1 << 40);
    let numbers = (any::<[u64; 3]>(), lives, 200u16..600, "[ -~]{0,20}");
    (vec(any::<u8>(), 0..60), any::<u8>(), vec(any::<u8>(), 0..30), headers, numbers).prop_map(|(primary, vary, variant, headers, ([response_time, age, len], (life, updating, error, kept), status, etag))| {
        let headers = headers.into_iter().map(|(n, v)| Header { name: n.into_bytes(), value: v.into_bytes() }).collect();
        let initial_age = age >> 1;
        let fresh = initial_age + life;
        let life = Life { fresh, updating: fresh + updating, error: fresh + error, kept: fresh + updating.max(error) + kept };
        let origin = Validators { etag: etag.into_bytes(), last_modified: Vec::new() };
        Head { primary, vary, variant, status, headers, origin, response_time, initial_age, life, len, sum: [3; 16] }
    })
}

proptest! {
    #[test]
    fn reading_anything_ends_well(data in vec(any::<u8>(), 0..300)) {
        check(&data);
        check(&sealed(&data));
        prop_assert!(name_again(&data).is_none_or(|again| again.as_bytes() == data));
    }

    #[test]
    fn a_head_reads_back_with_anything_behind_it(head in head(), body in vec(any::<u8>(), 0..50)) {
        let bytes = [head.encode().unwrap(), body].concat();
        prop_assert_eq!(check(&bytes), Some(head));
    }

    /// With the right checksum around it, a changed head is read, or refused, but never misread.
    #[test]
    fn a_changed_head_is_never_misread(head in head(), at in any::<prop::sample::Index>(), to in any::<u8>()) {
        let bytes = head.encode().unwrap();
        let mut told = bytes[16..bytes.len() - 32].to_vec();
        let at = at.index(told.len());
        told[at] = to;
        check(&sealed(&told));
    }
}
