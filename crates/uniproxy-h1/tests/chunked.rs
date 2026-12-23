//! Chunked transfer-coding decoder rules.
use crate::common;

use common::decode_all;
use uniproxy_h1::{ChunkedDecoder, H1Error, Limits};

fn body(input: &[u8]) -> Result<Vec<u8>, H1Error> {
    let (data, done, consumed) = decode_all(input)?;
    assert!(
        done,
        "expected done for {:?}",
        String::from_utf8_lossy(input)
    );
    assert_eq!(consumed, input.len());
    Ok(data)
}

#[test]
fn decodes_a_single_chunk() {
    assert_eq!(body(b"5\r\nhello\r\n0\r\n\r\n"), Ok(b"hello".to_vec()));
}

#[test]
fn decodes_several_chunks_and_upper_and_lower_hex() {
    assert_eq!(
        body(b"a\r\n0123456789\r\n1A\r\nABCDEFGHIJKLMNOPQRSTUVWXYZ\r\n0\r\n\r\n").map(|d| d.len()),
        Ok(10 + 26)
    );
    assert_eq!(
        body(b"A\r\n0123456789\r\n0\r\n\r\n").map(|d| d.len()),
        Ok(10)
    );
}

#[test]
fn zero_size_chunk_alone_ends_the_body() {
    assert_eq!(body(b"0\r\n\r\n"), Ok(Vec::new()));
}

#[test]
fn trailer_fields_are_accepted_and_skipped() {
    assert_eq!(
        body(b"1\r\nx\r\n0\r\nX-Sum: 1\r\nX-Other: a b\r\n\r\n"),
        Ok(b"x".to_vec())
    );
}

#[test]
fn sixteen_hex_digits_are_accepted_and_seventeen_are_not() {
    assert_eq!(
        body(b"0000000000000003\r\nabc\r\n0\r\n\r\n"),
        Ok(b"abc".to_vec())
    );
    assert_eq!(
        body(b"00000000000000003\r\nabc\r\n0\r\n\r\n"),
        Err(H1Error::ChunkSizeTooLarge)
    );
}

#[test]
fn largest_accepted_chunk_size_is_i64_max() {
    // Larger sizes are rejected (backends parsing into i64 would misread them); the
    // largest accepted one does not overflow.
    let mut dec = ChunkedDecoder::default();
    let r = dec.decode(b"7fffffffffffffff\r\n").unwrap();
    assert_eq!(r.consumed, 18);
    assert!(!r.done);
    assert!(r.data.is_none());
    assert!(ChunkedDecoder::default().decode(b"ffffffffffffffff\r\n").is_err());
}

#[test]
fn non_hex_or_empty_chunk_size_is_rejected() {
    for bad in [&b"g\r\n"[..], b"0x5\r\n", b"+5\r\n", b"-5\r\n", b"\r\n"] {
        assert_eq!(
            body(bad),
            Err(H1Error::InvalidChunkSize),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn space_after_size_without_semicolon_is_rejected() {
    assert_eq!(
        body(b"5 \r\nhello\r\n0\r\n\r\n"),
        Err(H1Error::InvalidChunkExtension)
    );
}

#[test]
fn space_before_semicolon_extension_is_accepted() {
    assert_eq!(body(b"5 ;a=b\r\nhello\r\n0\r\n\r\n"), Ok(b"hello".to_vec()));
}

#[test]
fn bare_lf_after_size_is_rejected() {
    assert_eq!(body(b"5\nhello\r\n0\r\n\r\n"), Err(H1Error::BareLf));
}

#[test]
fn cr_not_followed_by_lf_after_size_is_rejected() {
    assert_eq!(body(b"5\rXhello\r\n0\r\n\r\n"), Err(H1Error::BareCr));
}

#[test]
fn data_not_followed_by_crlf_is_rejected() {
    assert_eq!(
        body(b"5\r\nhelloX0\r\n\r\n"),
        Err(H1Error::InvalidChunkTerminator)
    );
    assert_eq!(body(b"5\r\nhello\n0\r\n\r\n"), Err(H1Error::BareLf));
    assert_eq!(body(b"5\r\nhello\rX0\r\n\r\n"), Err(H1Error::BareCr));
}

#[test]
fn chunk_extensions_in_valid_forms_are_accepted() {
    for ext in [
        &b";a"[..],
        b";a=b",
        b";a=\"b c\"",
        b";a=\"b\\\"c\"",
        b" ; a = b ; c",
        b";a=\"\"",
        b";a=\"\\\\\"",
    ] {
        let mut input = b"3".to_vec();
        input.extend_from_slice(ext);
        input.extend_from_slice(b"\r\nabc\r\n0\r\n\r\n");
        assert_eq!(
            body(&input),
            Ok(b"abc".to_vec()),
            "ext {:?}",
            String::from_utf8_lossy(ext)
        );
    }
}

#[test]
fn chunk_extensions_in_invalid_forms_are_rejected() {
    for ext in [
        &b";"[..],
        b";=a",
        b";a=",
        b";a=b c",
        b";a=\"b\r\n",
        b";a=\"b",
        b";a\x01",
        b";;a",
        b";a=\"\x01\"",
        b";a=b\"c\"",
    ] {
        let mut input = b"3".to_vec();
        input.extend_from_slice(ext);
        input.extend_from_slice(b"\r\nabc\r\n0\r\n\r\n");
        let err = body(&input).unwrap_err();
        assert!(
            matches!(
                err,
                H1Error::InvalidChunkExtension | H1Error::BareCr | H1Error::BareLf
            ),
            "ext {:?} gave {err:?}",
            String::from_utf8_lossy(ext)
        );
    }
}

/// Builds "1" + ext + CRLF + one data byte + CRLF + last chunk, where `ext` is
/// the extension text after the size digits (including the leading ';').
fn with_extension(ext: &[u8]) -> Vec<u8> {
    let mut input = b"1".to_vec();
    input.extend_from_slice(ext);
    input.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
    input
}

#[test]
fn chunk_extension_line_of_exactly_4096_bytes_is_accepted() {
    // The extension part counts everything after the size digits up to CRLF, ';' included.
    let mut ext = b";".to_vec();
    ext.extend(std::iter::repeat_n(b'a', 4095));
    assert_eq!(ext.len(), 4096);
    assert_eq!(body(&with_extension(&ext)), Ok(b"x".to_vec()));
}

#[test]
fn chunk_extension_longer_than_4096_bytes_is_rejected() {
    let mut ext = b";".to_vec();
    ext.extend(std::iter::repeat_n(b'a', 4096));
    assert_eq!(ext.len(), 4097);
    assert_eq!(
        body(&with_extension(&ext)),
        Err(H1Error::ChunkExtensionTooLong)
    );
    assert_eq!(H1Error::ChunkExtensionTooLong.status_code(), 400);
}

#[test]
fn trailer_section_is_bounded_by_limits() {
    let limits = Limits {
        max_headers: 1,
        ..Limits::default()
    };
    let mut dec = ChunkedDecoder::new(limits);
    let err = dec.decode(b"0\r\nA: 1\r\nB: 2\r\n\r\n").unwrap_err();
    assert_eq!(err, H1Error::TooManyHeaders);

    let limits = Limits {
        max_head_bytes: 8,
        ..Limits::default()
    };
    let mut dec = ChunkedDecoder::new(limits);
    let err = dec.decode(b"0\r\nA: 1234567\r\n\r\n").unwrap_err();
    assert_eq!(err, H1Error::HeadTooLarge);
}

#[test]
fn trailer_fields_follow_header_rules() {
    assert_eq!(body(b"0\r\n: x\r\n\r\n"), Err(H1Error::EmptyHeaderName));
    assert_eq!(
        body(b"0\r\nA : x\r\n\r\n"),
        Err(H1Error::WhitespaceBeforeColon)
    );
    assert_eq!(body(b"0\r\nA x\r\n\r\n"), Err(H1Error::MissingColon));
    assert_eq!(body(b"0\r\n A: x\r\n\r\n"), Err(H1Error::ObsFold));
    assert_eq!(
        body(b"0\r\nA: x\x01\r\n\r\n"),
        Err(H1Error::InvalidHeaderValue)
    );
    assert_eq!(
        body(b"0\r\nA\x01: x\r\n\r\n"),
        Err(H1Error::InvalidHeaderName)
    );
    assert_eq!(body(b"0\r\nA: x\n\r\n"), Err(H1Error::BareLf));
    assert_eq!(body(b"0\n\r\n"), Err(H1Error::BareLf));
}

#[test]
fn trailer_name_length_is_bounded() {
    let limits = Limits {
        max_header_name_len: 2,
        ..Limits::default()
    };
    let mut dec = ChunkedDecoder::new(limits);
    assert_eq!(
        dec.decode(b"0\r\nABC: x\r\n\r\n").unwrap_err(),
        H1Error::HeaderNameTooLong
    );
}

#[test]
fn data_is_reported_as_ranges_of_the_input() {
    let mut dec = ChunkedDecoder::default();
    let input = b"4\r\nab";
    let r = dec.decode(input).unwrap();
    assert_eq!(r.consumed, input.len());
    assert_eq!(r.data, Some(3..5));
    assert!(!r.done);

    // One call returns at most one data run. The caller keeps feeding the rest.
    let input2 = b"cd\r\n0\r\n\r\nTAIL";
    let r = dec.decode(input2).unwrap();
    assert_eq!(r.data, Some(0..2));
    assert!(!r.done);
    // The first call consumed exactly the two data bytes, so the rest starts at offset 2.
    let rest = &input2[r.consumed..];
    let r = dec.decode(rest).unwrap();
    assert!(r.done);
    assert_eq!(
        &rest[r.consumed..],
        b"TAIL",
        "bytes after the last chunk belong to the caller"
    );
}

#[test]
fn done_decoder_consumes_nothing_more() {
    let mut dec = ChunkedDecoder::default();
    let r = dec.decode(b"0\r\n\r\n").unwrap();
    assert!(r.done);
    let r2 = dec.decode(b"more").unwrap();
    assert_eq!((r2.consumed, r2.data, r2.done), (0, None, true));
}

#[test]
fn input_split_into_single_bytes_decodes_the_same() {
    let whole = b"5;x=y\r\nhello\r\n3\r\nabc\r\n0\r\nT: v\r\n\r\n";
    let expected = body(whole).unwrap();
    let mut dec = ChunkedDecoder::default();
    let mut out = Vec::new();
    let mut pending = Vec::new();
    for &b in whole.iter() {
        pending.push(b);
        let r = dec.decode(&pending).unwrap();
        if let Some(range) = r.data {
            out.extend_from_slice(&pending[range]);
        }
        pending.drain(..r.consumed);
    }
    assert!(pending.is_empty());
    assert_eq!(out, expected);
}

#[test]
fn trailers_are_kept_on_request_however_they_are_cut() {
    let body = b"3\r\nabc\r\n0\r\ngrpc-status: 0\r\nX-Empty:\r\nx-a: \t b c \r\n\r\nGET /next";
    for cut in 1..body.len() {
        let mut d = ChunkedDecoder::keeping_trailers(Limits::default());
        let (mut pos, mut done) = (0, false);
        for end in [cut, body.len()] {
            while pos < end && !done {
                let r = d.decode(&body[pos..end]).unwrap();
                pos += r.consumed;
                done = r.done;
            }
        }
        assert!(done && &body[pos..] == b"GET /next");
        let got: Vec<_> = d.trailers().map(|h| (h.name, h.value)).collect();
        assert_eq!(got, [(&b"grpc-status"[..], &b"0"[..]), (b"X-Empty", b""), (b"x-a", b"b c")], "cut at {cut}");
    }
    let mut d = ChunkedDecoder::new(Limits::default());
    assert!(d.decode(b"0\r\na: b\r\n\r\n").unwrap().done);
    assert_eq!(d.trailers().count(), 0);
}
