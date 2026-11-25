//! Huffman coding for HPACK string literals (RFC 7541 section 5.2, Appendix B).
//!
//! Decoding is table-driven and consumes four bits per step. Each state of the
//! code's binary tree has a row of 16 entries, one per nibble. An entry gives the
//! next state and at most one emitted symbol (a 5-bit minimum code length means a
//! nibble can finish at most one code). The table is built once from the RFC
//! code list, which must be a complete prefix code.

use super::{HpackError, tables::HUFFMAN_CODES};
use std::sync::OnceLock;

#[cfg(test)]
const NONE: usize = usize::MAX;
#[cfg(test)]
const EMIT: u8 = 1;
#[cfg(test)]
const FAIL: u8 = 2;
const EOS: u16 = 256;

/// Number of octets the Huffman coding of `src` occupies, including padding.
pub(super) fn encoded_len(src: &[u8]) -> usize {
    let bits: usize = src
        .iter()
        .map(|&b| usize::from(HUFFMAN_CODES[usize::from(b)].1))
        .sum();
    bits.div_ceil(8)
}

pub(super) fn encode(src: &[u8], out: &mut Vec<u8>) {
    // `acc` holds `n` pending bits in its low end; older bits are already emitted.
    let mut acc: u64 = 0;
    let mut n: u32 = 0;
    for &b in src {
        let (code, len) = HUFFMAN_CODES[usize::from(b)];
        acc = (acc << len) | u64::from(code);
        n += u32::from(len);
        while n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
        }
    }
    if n > 0 {
        // Pad with the most significant bits of EOS, which are all ones.
        let pad = 8 - n;
        out.push(((acc << pad) | ((1u64 << pad) - 1)) as u8);
    }
}

/// Decodes `src` and appends the result to `out`. Fails with `TooLarge` before
/// writing a byte that would exceed `max_out` additional octets. On failure
/// `out` may hold a partial result, so callers decode into scratch space.
///
/// A 64-bit buffer holds the next input bits, most significant first. Codes of up to
/// [`FAST_BITS`] bits (nearly all of printable ASCII) take one lookup per symbol; longer
/// ones are decoded canonically (the RFC code is canonical, checked when the tables are
/// built). The nibble state machine below is the reference it is tested against.
pub(super) fn decode(src: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<(), DecodeFailure> {
    let t = fast_tables();
    let start = out.len();
    out.reserve(src.len() * 8 / 5 + 1);
    let mut acc: u64 = 0; // pending bits, MSB-aligned; the rest are zero
    let mut nbits: u32 = 0;
    let mut pos = 0usize;
    loop {
        // Refill whole bytes while they fit (at least 57 bits then, unless the input ends).
        if pos + 8 <= src.len() && nbits <= 56 {
            let word = u64::from_be_bytes(src[pos..pos + 8].try_into().expect("8 bytes"));
            let take = (63 - nbits) / 8; // bytes that fit
            acc |= (word >> nbits) & !(u64::MAX >> (nbits + take * 8));
            nbits += take * 8;
            pos += take as usize;
        } else {
            while nbits <= 56 && pos < src.len() {
                acc |= u64::from(src[pos]) << (56 - nbits);
                nbits += 8;
                pos += 1;
            }
        }
        if nbits == 0 {
            return Ok(());
        }
        let entry = t.fast[(acc >> (64 - FAST_BITS)) as usize];
        if entry != 0 {
            // One or two whole codes in the next FAST_BITS bits.
            let len1 = (entry >> 16) & 0x1f;
            let len2 = (entry >> 21) & 0x1f;
            if len1 + len2 <= nbits && len2 != 0 {
                if out.len() - start + 2 > max_out {
                    // Room for at most the first one: emit it, then report.
                    if out.len() - start < max_out {
                        out.push(entry as u8);
                    }
                    return Err(DecodeFailure::TooLarge);
                }
                out.extend_from_slice(&[entry as u8, (entry >> 8) as u8]);
                acc <<= len1 + len2;
                nbits -= len1 + len2;
                continue;
            }
            if len1 <= nbits {
                if out.len() - start >= max_out {
                    return Err(DecodeFailure::TooLarge);
                }
                out.push(entry as u8);
                acc <<= len1;
                nbits -= len1;
                continue;
            }
        }
        let (sym, len) = t.long_code(acc);
        if len > nbits {
            // Not a whole code: the tail must be padding, at most 7 bits, all ones (the
            // zero fill makes any other tail differ from the all-ones mask).
            let mask = !(u64::MAX >> nbits);
            return if pos == src.len() && nbits <= 7 && acc & mask == mask { Ok(()) } else { Err(DecodeFailure::Invalid) };
        }
        if sym == EOS {
            return Err(DecodeFailure::Invalid);
        }
        if out.len() - start >= max_out {
            return Err(DecodeFailure::TooLarge);
        }
        out.push(sym as u8);
        acc <<= len;
        nbits -= len;
    }
}

/// Codes of at most this many bits are decoded with one table lookup, two at a time when
/// both fit (most ASCII codes are 5 to 8 bits). 4096 entries of 4 bytes: 16 KiB, in L1.
const FAST_BITS: u32 = 12;

struct FastTables {
    /// Indexed by the next `FAST_BITS` bits: `sym1 | sym2 << 8 | len1 << 16 | len2 << 21`
    /// (len2 = 0: one symbol), or 0 when the first code is longer than `FAST_BITS`.
    fast: Vec<u32>,
    /// Canonical decoding by length: `limit[l]` is one past the last code of length `l`,
    /// left-aligned to 32 bits; `first[l]` the first code of length `l`; `offset[l]` the
    /// index of its symbol in `syms`.
    limit: [u64; 31],
    first: [u32; 31],
    offset: [u16; 31],
    syms: Vec<u16>,
    /// The first code longer than `FAST_BITS`, left-aligned to 32 bits.
    long_start: u64,
}

impl FastTables {
    /// A code longer than `FAST_BITS`: (symbol, length). Length 31 (more than any input
    /// can hold) when no code matches, which happens only for an incomplete tail.
    #[inline(never)]
    fn long_code(&self, acc: u64) -> (u16, u32) {
        let top = acc >> 32; // next 32 bits
        // Below the first long code: a short code cut off by the end of the input.
        if top < self.long_start {
            return (0, 31);
        }
        for l in FAST_BITS + 1..=30 {
            if top < self.limit[l as usize] {
                let code = (top >> (32 - l)) as u32;
                let i = usize::from(self.offset[l as usize]) + (code - self.first[l as usize]) as usize;
                return (self.syms[i], l);
            }
        }
        (0, 31)
    }
}

fn fast_tables() -> &'static FastTables {
    static T: OnceLock<FastTables> = OnceLock::new();
    T.get_or_init(build_fast_tables)
}

fn build_fast_tables() -> FastTables {
    // Symbols sorted by (length, code); canonical means codes of each length are
    // consecutive and start at (last code of the previous length + 1) << 1.
    let mut order: Vec<u16> = (0..=256u16).collect();
    order.sort_by_key(|&s| {
        let (code, len) = HUFFMAN_CODES[usize::from(s)];
        (len, code)
    });
    let mut t = FastTables { fast: vec![0; 1 << FAST_BITS], limit: [0; 31], first: [0; 31], offset: [0; 31], syms: Vec::new(), long_start: 0 };
    let mut next: u32 = 0;
    let mut prev_len = 0u8;
    for &s in &order {
        let (code, len) = HUFFMAN_CODES[usize::from(s)];
        next <<= len - prev_len;
        prev_len = len;
        assert_eq!(code, next, "HPACK Huffman code must be canonical");
        next += 1;
        let l = usize::from(len);
        if u32::from(len) > FAST_BITS {
            if t.syms.is_empty() {
                t.long_start = u64::from(code) << (32 - l);
            }
            if t.limit[l] == 0 {
                t.first[l] = code;
                t.offset[l] = t.syms.len() as u16;
            }
            t.syms.push(s);
            t.limit[l] = u64::from(code + 1) << (32 - l);
        }
    }
    // Fill the fast table: decode the first (and, if it fits, a second) short code of
    // every FAST_BITS-bit pattern. EOS is 30 bits, so it never appears here.
    let short: Vec<(u32, u8, u32)> = (0..=255u16)
        .map(|s| (HUFFMAN_CODES[usize::from(s)], s as u8))
        .filter(|&((_, len), _)| u32::from(len) <= FAST_BITS)
        .map(|((code, len), s)| (code, s, u32::from(len)))
        .collect();
    let find = |bits: u32, avail: u32| short.iter().find(|&&(code, _, len)| len <= avail && bits >> (avail - len) == code).copied();
    for (idx, e) in t.fast.iter_mut().enumerate() {
        let idx = idx as u32;
        if let Some((_, s1, l1)) = find(idx, FAST_BITS) {
            let rest = idx & ((1 << (FAST_BITS - l1)) - 1);
            let (s2, l2) = match find(rest, FAST_BITS - l1) {
                Some((_, s2, l2)) => (s2, l2),
                None => (0, 0),
            };
            *e = u32::from(s1) | u32::from(s2) << 8 | l1 << 16 | l2 << 21;
        }
    }
    // A length with no codes takes the bound of the previous one, so the scan in
    // `long_code` passes over it.
    for l in (FAST_BITS as usize + 1)..=30 {
        if t.limit[l] == 0 {
            t.limit[l] = t.limit[l - 1];
        }
    }
    t
}

/// The nibble state machine (four bits per step). The reference for [`decode`].
#[cfg(test)]
pub(super) fn decode_nibbles(src: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<(), DecodeFailure> {
    let table = table();
    let start = out.len();
    let mut state = 0usize;
    for &byte in src {
        for nibble in [byte >> 4, byte & 0x0f] {
            let step = table.steps[state][usize::from(nibble)];
            if step.flags & FAIL != 0 {
                return Err(DecodeFailure::Invalid);
            }
            if step.flags & EMIT != 0 {
                if out.len() - start >= max_out {
                    return Err(DecodeFailure::TooLarge);
                }
                out.push(step.sym);
            }
            state = usize::from(step.next);
        }
    }
    // The pending bits must be at most seven, and all ones (a prefix of EOS).
    if table.padding_ok[state] {
        Ok(())
    } else {
        Err(DecodeFailure::Invalid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DecodeFailure {
    TooLarge,
    Invalid,
}

impl From<DecodeFailure> for HpackError {
    fn from(f: DecodeFailure) -> Self {
        match f {
            DecodeFailure::TooLarge => HpackError::HeaderTooLarge,
            DecodeFailure::Invalid => HpackError::InvalidHuffman,
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Default)]
struct Step {
    next: u8,
    sym: u8,
    flags: u8,
}

#[cfg(test)]
struct DecodeTable {
    steps: Vec<[Step; 16]>,
    padding_ok: Vec<bool>,
}

#[cfg(test)]
fn table() -> &'static DecodeTable {
    static TABLE: OnceLock<DecodeTable> = OnceLock::new();
    TABLE.get_or_init(build_table)
}

#[cfg(test)]
struct Node {
    child: [usize; 2],
    sym: Option<u16>,
    depth: u32,
    all_ones: bool,
}

#[cfg(test)]
fn build_table() -> DecodeTable {
    let mut nodes = vec![Node {
        child: [NONE; 2],
        sym: None,
        depth: 0,
        all_ones: true,
    }];
    for (sym, &(code, len)) in HUFFMAN_CODES.iter().enumerate() {
        let mut cur = 0;
        for i in (0..len).rev() {
            let bit = ((code >> i) & 1) as usize;
            if nodes[cur].child[bit] == NONE {
                let depth = nodes[cur].depth + 1;
                let all_ones = nodes[cur].all_ones && bit == 1;
                nodes.push(Node {
                    child: [NONE; 2],
                    sym: None,
                    depth,
                    all_ones,
                });
                let idx = nodes.len() - 1;
                nodes[cur].child[bit] = idx;
            }
            cur = nodes[cur].child[bit];
        }
        nodes[cur].sym = Some(sym as u16);
    }

    // Internal nodes are the decoder states, numbered in creation order (root = 0).
    let mut state_of = vec![NONE; nodes.len()];
    let mut internal = Vec::new();
    for (i, n) in nodes.iter().enumerate() {
        if n.sym.is_none() {
            state_of[i] = internal.len();
            internal.push(i);
        }
    }

    let mut steps = Vec::with_capacity(internal.len());
    let mut padding_ok = Vec::with_capacity(internal.len());
    for &start in &internal {
        let mut row = [Step::default(); 16];
        for (nibble, slot) in row.iter_mut().enumerate() {
            let mut cur = start;
            let mut flags = 0u8;
            let mut sym = 0u8;
            for i in (0..4).rev() {
                let bit = (nibble >> i) & 1;
                cur = nodes[cur].child[bit];
                if let Some(s) = nodes[cur].sym {
                    if s == EOS {
                        flags |= FAIL;
                        break;
                    }
                    debug_assert!(flags & EMIT == 0, "two symbols in one nibble cannot happen");
                    flags |= EMIT;
                    sym = s as u8;
                    cur = 0;
                }
            }
            let next = if flags & FAIL != 0 { 0 } else { state_of[cur] };
            debug_assert!(next != NONE || flags & FAIL != 0);
            *slot = Step {
                next: next as u8,
                sym,
                flags,
            };
        }
        steps.push(row);
        let node = &nodes[start];
        padding_ok.push(node.depth <= 7 && node.all_ones);
    }
    DecodeTable { steps, padding_ok }
}

#[cfg(test)]
mod fast_equivalence {
    use super::*;
    use proptest::prelude::*;

    fn both(src: &[u8], max: usize) -> (Result<Vec<u8>, DecodeFailure>, Result<Vec<u8>, DecodeFailure>) {
        let (mut a, mut b) = (Vec::new(), Vec::new());
        let ra = decode(src, &mut a, max).map(|()| a);
        let rb = decode_nibbles(src, &mut b, max).map(|()| b);
        (ra, rb)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20000))]
        #[test]
        fn arbitrary_bytes_decode_like_the_nibble_machine(src in proptest::collection::vec(any::<u8>(), 0..40), max in 0usize..80) {
            let (a, b) = both(&src, max);
            prop_assert_eq!(a, b);
        }

        #[test]
        fn encodings_round_trip_and_agree(text in proptest::collection::vec(any::<u8>(), 0..200), max in 0usize..250) {
            let mut enc = Vec::new();
            encode(&text, &mut enc);
            let (a, b) = both(&enc, max);
            prop_assert_eq!(&a, &b);
            if max >= text.len() {
                prop_assert_eq!(a, Ok(text));
            }
        }

        #[test]
        fn encodings_with_a_corrupted_tail_agree(text in proptest::collection::vec(any::<u8>(), 1..60), last in any::<u8>()) {
            let mut enc = Vec::new();
            encode(&text, &mut enc);
            *enc.last_mut().unwrap() = last;
            let (a, b) = both(&enc, 1000);
            prop_assert_eq!(a, b);
        }
    }

    #[test]
    fn eos_and_long_padding_are_rejected() {
        // EOS (30 ones) in the data, and 8+ bits of padding.
        for src in [&[0xff, 0xff, 0xff, 0xff][..], &[0xff][..], &[0x1f, 0xff][..]] {
            let (a, b) = both(src, 100);
            assert_eq!(a, b, "{src:x?}");
            assert_eq!(a, Err(DecodeFailure::Invalid), "{src:x?}");
        }
    }
}

#[cfg(test)]
#[test]
#[ignore]
fn bench_huffman_only() {
    let text = b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8";
    let mut enc = Vec::new();
    encode(text, &mut enc);
    let mut out = Vec::with_capacity(512);
    type Dec = fn(&[u8], &mut Vec<u8>, usize) -> Result<(), DecodeFailure>;
    for (name, f) in [("fast", decode as Dec), ("nibbles", decode_nibbles as Dec)] {
        let t = std::time::Instant::now();
        for _ in 0..1_000_000 {
            out.clear();
            f(std::hint::black_box(&enc), &mut out, 4096).unwrap();
        }
        println!("{name}: {:.1} ns for {} bytes", t.elapsed().as_nanos() as f64 / 1e6, text.len());
    }
}
