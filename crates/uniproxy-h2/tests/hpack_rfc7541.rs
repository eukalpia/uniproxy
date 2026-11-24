//! RFC 7541 Appendix C examples, byte for byte, including dynamic table state.
//! C.3-C.6 come from `support/rfc7541_appendix_c.rs`, generated from the RFC text.

#[path = "support/rfc7541_appendix_c.rs"]
mod data;

use uniproxy_h2::hpack::{DecodeLimits, Decoder, Encoder, Indexing};

fn limits() -> DecodeLimits {
    DecodeLimits {
        max_header_list_size: 1 << 20,
        max_header_size: 1 << 20,
        max_headers: 1000,
    }
}

fn decode(d: &mut Decoder, wire: &[u8]) -> Vec<(Vec<u8>, Vec<u8>, bool)> {
    let mut out = Vec::new();
    d.decode(wire, &limits(), &mut |n: &[u8], v: &[u8], s: bool| {
        out.push((n.to_vec(), v.to_vec(), s))
    })
    .unwrap_or_else(|e| panic!("decode failed: {e}"));
    out
}

fn assert_table(d: &Decoder, want: &[(&str, &str)], size: usize, id: &str) {
    let got: Vec<(Vec<u8>, Vec<u8>)> = d
        .dynamic_table_entries()
        .map(|(n, v)| (n.to_vec(), v.to_vec()))
        .collect();
    let want: Vec<(Vec<u8>, Vec<u8>)> = want
        .iter()
        .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect();
    assert_eq!(got, want, "{id}: dynamic table entries");
    assert_eq!(d.dynamic_table_size(), size, "{id}: dynamic table size");
}

#[test]
fn appendix_c3_and_c5_decode_without_huffman() {
    for g in data::GROUPS.iter().filter(|g| !g.huffman) {
        let mut d = Decoder::new(g.max_table_size);
        for b in g.blocks {
            let got = decode(&mut d, b.wire);
            let want: Vec<_> = b
                .headers
                .iter()
                .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec(), false))
                .collect();
            assert_eq!(got, want, "{}", b.id);
            assert_table(&d, b.table, b.table_size, b.id);
        }
    }
}

#[test]
fn appendix_c4_and_c6_decode_with_huffman() {
    for g in data::GROUPS.iter().filter(|g| g.huffman) {
        let mut d = Decoder::new(g.max_table_size);
        for b in g.blocks {
            let got = decode(&mut d, b.wire);
            let want: Vec<_> = b
                .headers
                .iter()
                .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec(), false))
                .collect();
            assert_eq!(got, want, "{}", b.id);
            assert_table(&d, b.table, b.table_size, b.id);
        }
    }
}

#[test]
fn appendix_c3_to_c6_encode_byte_for_byte() {
    for g in data::GROUPS {
        let mut e = Encoder::new(g.max_table_size);
        e.set_huffman(g.huffman);
        for b in g.blocks {
            let mut out = Vec::new();
            e.encode(
                b.headers
                    .iter()
                    .map(|(n, v)| (n.as_bytes(), v.as_bytes(), Indexing::Incremental)),
                &mut out,
            );
            assert_eq!(out.as_slice(), b.wire, "{} {}", g.name, b.id);
            let got: Vec<(Vec<u8>, Vec<u8>)> = e
                .dynamic_table_entries()
                .map(|(n, v)| (n.to_vec(), v.to_vec()))
                .collect();
            let want: Vec<(Vec<u8>, Vec<u8>)> = b
                .table
                .iter()
                .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect();
            assert_eq!(got, want, "{}: encoder table", b.id);
            assert_eq!(
                e.dynamic_table_size(),
                b.table_size,
                "{}: encoder table size",
                b.id
            );
        }
    }
}

// ---- C.2: representations, one at a time ------------------------------------

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .flat_map(|w| {
            (0..w.len())
                .step_by(2)
                .map(move |i| u8::from_str_radix(&w[i..i + 2], 16).unwrap())
        })
        .collect()
}

#[test]
fn appendix_c2_1_literal_with_indexing() {
    let wire = hex("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572");
    let mut e = Encoder::new(4096);
    e.set_huffman(false);
    let mut out = Vec::new();
    e.encode(
        [(
            &b"custom-key"[..],
            &b"custom-header"[..],
            Indexing::Incremental,
        )],
        &mut out,
    );
    assert_eq!(out, wire);
    assert_eq!(e.dynamic_table_size(), 55);

    let mut d = Decoder::new(4096);
    assert_eq!(
        decode(&mut d, &wire),
        vec![(b"custom-key".to_vec(), b"custom-header".to_vec(), false)]
    );
    assert_table(&d, &[("custom-key", "custom-header")], 55, "C.2.1");
}

#[test]
fn appendix_c2_2_literal_without_indexing() {
    let wire = hex("040c 2f73 616d 706c 652f 7061 7468");
    let mut e = Encoder::new(4096);
    e.set_huffman(false);
    let mut out = Vec::new();
    e.encode(
        [(&b":path"[..], &b"/sample/path"[..], Indexing::Without)],
        &mut out,
    );
    assert_eq!(out, wire);
    assert_eq!(e.dynamic_table_size(), 0);
    let mut d = Decoder::new(4096);
    assert_eq!(
        decode(&mut d, &wire),
        vec![(b":path".to_vec(), b"/sample/path".to_vec(), false)]
    );
    assert_table(&d, &[], 0, "C.2.2");
}

#[test]
fn appendix_c2_3_literal_never_indexed() {
    let wire = hex("1008 7061 7373 776f 7264 0673 6563 7265 74");
    let mut e = Encoder::new(4096);
    e.set_huffman(false);
    let mut out = Vec::new();
    e.encode(
        [(&b"password"[..], &b"secret"[..], Indexing::Never)],
        &mut out,
    );
    assert_eq!(out, wire);
    let mut d = Decoder::new(4096);
    assert_eq!(
        decode(&mut d, &wire),
        vec![(b"password".to_vec(), b"secret".to_vec(), true)]
    );
    assert_table(&d, &[], 0, "C.2.3");
}

#[test]
fn appendix_c2_4_indexed() {
    let wire = hex("82");
    let mut e = Encoder::new(4096);
    let mut out = Vec::new();
    e.encode(
        [(&b":method"[..], &b"GET"[..], Indexing::Incremental)],
        &mut out,
    );
    assert_eq!(out, wire);
    let mut d = Decoder::new(4096);
    assert_eq!(
        decode(&mut d, &wire),
        vec![(b":method".to_vec(), b"GET".to_vec(), false)]
    );
    assert_table(&d, &[], 0, "C.2.4");
}
