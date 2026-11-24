#![no_main]

//! Differential check of request framing. `request_body` and `ChunkedDecoder` must agree with a
//! small reference implementation on the subset the reference understands:
//!
//! * no body when the head has neither Content-Length nor Transfer-Encoding;
//! * exactly one Content-Length with digits only gives `Length(n)`;
//! * exactly one `Transfer-Encoding: chunked` gives `Chunked`;
//! * Content-Length together with Transfer-Encoding must be rejected;
//! * chunked bodies without chunk extensions or trailers: the reference decodes them, and the
//!   decoder must return the same bytes and the same consumed count.
//!
//! Inputs outside that subset (extensions, trailers, long sizes, partial input) are skipped.

use libfuzzer_sys::fuzz_target;
use uniproxy_h1::{BodyKind, ChunkedDecoder, Header, Limits, Status, parse_request, request_body};

enum Reference {
    /// Complete body: decoded bytes and the number of input bytes the body occupies.
    Complete { body: Vec<u8>, consumed: usize },
    /// The input is a syntax error under RFC 9112 7.1 for any input the decoder must reject.
    Invalid,
    /// Partial input, or syntax outside the subset (extensions, trailers, ...). Not compared.
    Skip,
}

fn hex_value(b: u8) -> Option<u64> {
    match b {
        b'0'..=b'9' => Some(u64::from(b - b'0')),
        b'a'..=b'f' => Some(u64::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u64::from(b - b'A' + 10)),
        _ => None,
    }
}

fn reference_chunked(input: &[u8]) -> Reference {
    let len = input.len();
    let mut pos = 0usize;
    let mut body = Vec::new();
    loop {
        // Chunk size: 1 to 16 hex digits, then CRLF.
        let mut size = 0u64;
        let mut digits = 0usize;
        while pos + digits < len {
            match hex_value(input[pos + digits]) {
                Some(v) => {
                    if digits == 16 {
                        return Reference::Skip;
                    }
                    size = size * 16 + v;
                    digits += 1;
                }
                None => break,
            }
        }
        if pos + digits == len {
            return Reference::Skip;
        }
        if digits == 0 {
            return match input[pos] {
                b';' | b' ' | b'\t' => Reference::Skip,
                _ => Reference::Invalid,
            };
        }
        pos += digits;
        match input[pos] {
            b'\r' => {
                if pos + 1 == len {
                    return Reference::Skip;
                }
                if input[pos + 1] != b'\n' {
                    return Reference::Invalid;
                }
                pos += 2;
            }
            // Extensions and BWS before CRLF are outside the subset.
            _ => return Reference::Skip,
        }

        if size == 0 {
            // No trailers in the subset: the body ends with a bare CRLF.
            if pos == len {
                return Reference::Skip;
            }
            if input[pos] == b'\r' {
                if pos + 1 == len {
                    return Reference::Skip;
                }
                if input[pos + 1] == b'\n' {
                    return Reference::Complete { body, consumed: pos + 2 };
                }
                return Reference::Invalid;
            }
            // Anything else starts a trailer field name. Field names are tokens (RFC 9110 5.1),
            // so a trailer line is outside the subset: the reference does not judge it.
            return Reference::Skip;
        }

        // Written without `size + 2`, which overflows for a 16-digit size near u64::MAX.
        let avail = (len - pos) as u64;
        if avail < 2 || size > avail - 2 {
            return Reference::Skip;
        }
        let size = size as usize;
        body.extend_from_slice(&input[pos..pos + size]);
        pos += size;
        if input[pos] != b'\r' || input[pos + 1] != b'\n' {
            return Reference::Invalid;
        }
        pos += 2;
    }
}

/// Runs the real decoder over the whole input, the way a caller does: feed, consume, repeat.
fn decoder_whole(input: &[u8]) -> Result<Option<(Vec<u8>, usize)>, uniproxy_h1::H1Error> {
    let mut dec = ChunkedDecoder::new(Limits::default());
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let d = dec.decode(&input[pos..])?;
        if let Some(range) = d.data {
            out.extend_from_slice(&input[pos + range.start..pos + range.end]);
        }
        pos += d.consumed;
        if d.done {
            return Ok(Some((out, pos)));
        }
        if d.consumed == 0 {
            return Ok(None);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    let mut headers = [Header::default(); 128];
    let Ok(Status::Complete { value, head_len }) = parse_request(data, &limits, &mut headers) else {
        return;
    };
    let body_input = &data[head_len..];

    let names = |n: &[u8]| {
        value
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(n))
            .collect::<Vec<_>>()
    };
    let cl = names(b"content-length");
    let te = names(b"transfer-encoding");
    let kind = request_body(&value);

    if !cl.is_empty() && !te.is_empty() {
        assert!(kind.is_err(), "Content-Length with Transfer-Encoding was accepted");
        return;
    }
    if cl.is_empty() && te.is_empty() {
        assert_eq!(kind, Ok(BodyKind::None), "no framing header but a body was announced");
    }
    if cl.len() == 1 && te.is_empty() {
        let v = cl[0].value;
        if !v.is_empty() && v.iter().all(u8::is_ascii_digit) {
            if let Some(n) = std::str::from_utf8(v).ok().and_then(|s| s.parse::<u64>().ok()) {
                assert_eq!(kind, Ok(BodyKind::Length(n)), "Content-Length {n}");
            }
        }
    }
    // Transfer-Encoding is rejected in HTTP/1.0, so the expectation applies to 1.1 only.
    if te.len() == 1
        && cl.is_empty()
        && value.version == uniproxy_h1::Version::Http11
        && te[0].value.eq_ignore_ascii_case(b"chunked")
    {
        assert_eq!(kind, Ok(BodyKind::Chunked), "chunked framing not recognized");
    }

    // Chunked bodies: compare the decoder with the reference on the body bytes.
    if kind == Ok(BodyKind::Chunked) {
        let reference = reference_chunked(body_input);
        let real = decoder_whole(body_input);
        match (reference, real) {
            (Reference::Complete { body, consumed }, Ok(Some((got, got_consumed)))) => {
                assert_eq!(got, body, "decoded body differs from the reference");
                assert_eq!(got_consumed, consumed, "consumed count differs from the reference");
            }
            (Reference::Complete { .. }, other) => {
                panic!("reference decoded a complete body, decoder gave {other:?}");
            }
            (Reference::Invalid, Ok(_)) => {
                panic!("decoder accepted a body the reference rejects");
            }
            (Reference::Invalid, Err(_)) | (Reference::Skip, _) => {}
        }
    }
});
