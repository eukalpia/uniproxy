//! The encoder is streaming: output is produced while input arrives, `flush` makes pending
//! data visible, and the state machine refuses use after `finish` without panicking.

use crate::common;

use common::{ALL_ALGOS, compress_in_chunks, decode, json_body};
use uniproxy_compress::{EncodeError, Encoder};

#[test]
fn output_is_produced_before_finish() {
    let body = json_body(1024 * 1024, 3);
    for algo in ALL_ALGOS {
        let mut enc = Encoder::new(algo, algo.default_level());
        let mut out = Vec::new();
        for piece in body.chunks(4096) {
            enc.encode(piece, &mut out).unwrap();
        }
        let before_finish = out.len();
        assert!(
            before_finish > 64 * 1024,
            "{algo:?}: only {before_finish} bytes before finish"
        );
        enc.finish(&mut out).unwrap();
        assert_eq!(decode(algo, &out), body, "{algo:?}");
    }
}

#[test]
fn flush_makes_pending_gzip_data_readable_without_finish() {
    let mut enc = Encoder::new(uniproxy_compress::Algo::Gzip, 6);
    let mut out = Vec::new();
    enc.encode(b"hello, streaming world", &mut out).unwrap();
    enc.flush(&mut out).unwrap();

    // Decode only what has been emitted so far: the data must already be there. The gzip
    // header we emit is the fixed 10 bytes, so the raw DEFLATE stream starts at offset 10.
    let mut d = flate2::Decompress::new(false);
    let mut plain = vec![0u8; 1024];
    d.decompress(&out[10..], &mut plain, flate2::FlushDecompress::Sync)
        .unwrap();
    let produced = d.total_out() as usize;
    assert_eq!(&plain[..produced], b"hello, streaming world");

    enc.finish(&mut out).unwrap();
    assert_eq!(
        decode(uniproxy_compress::Algo::Gzip, &out),
        b"hello, streaming world"
    );
}

#[test]
fn flush_emits_bytes_for_every_algo() {
    for algo in ALL_ALGOS {
        let mut enc = Encoder::new(algo, algo.default_level());
        let mut out = Vec::new();
        enc.encode(b"event: ping\n\n", &mut out).unwrap();
        enc.flush(&mut out).unwrap();
        assert!(!out.is_empty(), "{algo:?}: flush produced nothing");
    }
}

#[test]
fn empty_body_is_a_valid_stream() {
    for algo in ALL_ALGOS {
        let out = compress_in_chunks(algo, algo.default_level(), &[], 1);
        assert_eq!(decode(algo, &out), Vec::<u8>::new(), "{algo:?}");
        assert!(
            !out.is_empty(),
            "{algo:?}: an empty stream still has framing"
        );
    }
}

#[test]
fn encode_after_finish_is_an_error_not_a_panic() {
    for algo in ALL_ALGOS {
        let mut enc = Encoder::new(algo, algo.default_level());
        let mut out = Vec::new();
        enc.encode(b"abc", &mut out).unwrap();
        enc.finish(&mut out).unwrap();
        assert!(matches!(
            enc.encode(b"def", &mut out),
            Err(EncodeError::Finished)
        ));
        assert!(matches!(enc.flush(&mut out), Err(EncodeError::Finished)));
    }
}

#[test]
fn finish_is_idempotent() {
    for algo in ALL_ALGOS {
        let mut enc = Encoder::new(algo, algo.default_level());
        let mut out = Vec::new();
        enc.encode(b"abc", &mut out).unwrap();
        enc.finish(&mut out).unwrap();
        let len = out.len();
        enc.finish(&mut out).unwrap();
        assert_eq!(out.len(), len, "{algo:?}: second finish must add nothing");
        assert_eq!(decode(algo, &out), b"abc");
    }
}

#[test]
fn out_buffer_is_appended_not_replaced() {
    let mut enc = Encoder::new(uniproxy_compress::Algo::Brotli, 4);
    let mut out = b"HEAD".to_vec();
    enc.encode(b"payload", &mut out).unwrap();
    enc.finish(&mut out).unwrap();
    assert_eq!(&out[..4], b"HEAD");
    assert_eq!(
        decode(uniproxy_compress::Algo::Brotli, &out[4..]),
        b"payload"
    );
}

#[test]
fn out_of_range_levels_are_clamped_not_rejected() {
    for algo in ALL_ALGOS {
        for level in [0u32, 99, u32::MAX] {
            let body = json_body(5000, 1);
            let out = compress_in_chunks(algo, level, &body, 1000);
            assert_eq!(decode(algo, &out), body, "{algo:?} level {level}");
        }
    }
}

#[test]
fn encoder_and_policy_are_send() {
    fn assert_send<T: Send>() {}
    assert_send::<Encoder>();
    assert_send::<uniproxy_compress::Policy>();
}
