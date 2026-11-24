//! Huffman coding for HPACK string literals (RFC 7541 section 5.2, Appendix B).
//!
//! Decoding is table-driven and consumes four bits per step. Each state of the
//! code's binary tree has a row of 16 entries, one per nibble. An entry gives the
//! next state and at most one emitted symbol (a 5-bit minimum code length means a
//! nibble can finish at most one code). The table is built once from the RFC
//! code list, which must be a complete prefix code.

use super::{HpackError, tables::HUFFMAN_CODES};
use std::sync::OnceLock;

const NONE: usize = usize::MAX;
const EMIT: u8 = 1;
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
pub(super) fn decode(src: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<(), DecodeFailure> {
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

#[derive(Clone, Copy, Default)]
struct Step {
    next: u8,
    sym: u8,
    flags: u8,
}

struct DecodeTable {
    steps: Vec<[Step; 16]>,
    padding_ok: Vec<bool>,
}

fn table() -> &'static DecodeTable {
    static TABLE: OnceLock<DecodeTable> = OnceLock::new();
    TABLE.get_or_init(build_table)
}

struct Node {
    child: [usize; 2],
    sym: Option<u16>,
    depth: u32,
    all_ones: bool,
}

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
