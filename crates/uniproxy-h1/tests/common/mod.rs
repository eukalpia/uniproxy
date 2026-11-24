//! Helpers shared by the integration tests.
#![allow(dead_code)]

use uniproxy_h1::{
    BodyKind, ChunkedDecoder, H1Error, Header, Limits, Method, Status, parse_request,
    parse_response, request_body, response_body,
};

/// Parses a request with default limits and returns the error. Panics if it parses.
pub fn req_err(buf: &[u8]) -> H1Error {
    req_err_with(buf, &Limits::default(), 128)
}

/// Parses a request with explicit limits and `slots` output slots and returns the error.
pub fn req_err_with(buf: &[u8], limits: &Limits, slots: usize) -> H1Error {
    let mut hs = vec![Header::default(); slots];
    match parse_request(buf, limits, &mut hs) {
        Err(e) => e,
        Ok(s) => panic!("expected a parse error, got {s:?}"),
    }
}

/// Parses a response with default limits and returns the error. Panics if it parses.
pub fn res_err(buf: &[u8]) -> H1Error {
    let mut hs = vec![Header::default(); 128];
    match parse_response(buf, &Limits::default(), &mut hs) {
        Err(e) => e,
        Ok(s) => panic!("expected a parse error, got {s:?}"),
    }
}

/// True when a request parse of `buf` returns `Partial`.
pub fn req_is_partial(buf: &[u8]) -> bool {
    let mut hs = vec![Header::default(); 128];
    matches!(
        parse_request(buf, &Limits::default(), &mut hs),
        Ok(Status::Partial)
    )
}

/// Parses a complete request head and returns its body framing.
pub fn req_body(buf: &[u8]) -> Result<BodyKind, H1Error> {
    let mut hs = vec![Header::default(); 128];
    match parse_request(buf, &Limits::default(), &mut hs)? {
        Status::Complete { value, .. } => request_body(&value),
        Status::Partial => panic!("expected a complete request head"),
    }
}

/// Parses a complete response head and returns its body framing for `method`.
pub fn res_body(buf: &[u8], method: Method<'_>) -> Result<BodyKind, H1Error> {
    let mut hs = vec![Header::default(); 128];
    match parse_response(buf, &Limits::default(), &mut hs)? {
        Status::Complete { value, .. } => response_body(&value, &method),
        Status::Partial => panic!("expected a complete response head"),
    }
}

/// Decodes a whole chunked body in one go. Returns the decoded bytes, whether
/// the decoder reached the end, and how many input bytes were consumed.
pub fn decode_all(input: &[u8]) -> Result<(Vec<u8>, bool, usize), H1Error> {
    let mut dec = ChunkedDecoder::default();
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let r = dec.decode(&input[pos..])?;
        if let Some(range) = r.data.clone() {
            out.extend_from_slice(&input[pos + range.start..pos + range.end]);
        }
        pos += r.consumed;
        if r.done {
            return Ok((out, true, pos));
        }
        if r.consumed == 0 {
            return Ok((out, false, pos));
        }
    }
}
