//! The SIMD head-end search agrees with the byte-by-byte one on any input and any split.

use proptest::prelude::*;
use uniproxy_http::io::{find_head_end, find_head_end_scalar};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]
    #[test]
    fn simd_and_scalar_agree(data in proptest::collection::vec(prop_oneof![Just(b'\r'), Just(b'\n'), Just(b'a'), any::<u8>()], 0..300), split in 0usize..300) {
        // Incremental use: scan a prefix first, then the whole buffer, as read_head does.
        let cut = split.min(data.len());
        let (mut a, mut b) = (0usize, 0usize);
        let ra = find_head_end(&data[..cut], &mut a);
        let rb = find_head_end_scalar(&data[..cut], &mut b);
        prop_assert_eq!(ra, rb);
        prop_assert_eq!(a, b);
        if ra.is_none() {
            prop_assert_eq!(find_head_end(&data, &mut a), find_head_end_scalar(&data, &mut b));
            prop_assert_eq!(a, b);
        }
    }
}

#[test]
#[ignore]
fn bench_head_end() {
    let mut head = b"GET /api/v1/items?id=42 HTTP/1.1\r\nHost: example.com\r\n".to_vec();
    for i in 0..20 {
        head.extend_from_slice(format!("X-Header-{i}: some-reasonably-long-value-{i}\r\n").as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    for (name, f) in [("simd", find_head_end as fn(&[u8], &mut usize) -> Option<usize>), ("scalar", find_head_end_scalar)] {
        let t = std::time::Instant::now();
        let mut sum = 0usize;
        for _ in 0..1_000_000 {
            let mut s = 0;
            sum += f(std::hint::black_box(&head), &mut s).unwrap();
        }
        println!("{name}: {:.1} ns per {}-byte head ({sum})", t.elapsed().as_nanos() as f64 / 1e6, head.len());
    }
}
