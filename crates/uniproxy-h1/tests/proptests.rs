//! Property tests: round trips, no panics on arbitrary bytes, and split-input equivalence.
use crate::common;

use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use uniproxy_h1::{
    ChunkedDecoder, H1Error, Header, Limits, Method, Status, Version, parse_request,
    parse_response, request_body, response_body,
};

/// Owned view of a parsed request head, for comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Owned {
    method: Vec<u8>,
    target: Vec<u8>,
    version: Version,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The wire token for a method.
fn method_token(m: &Method<'_>) -> Vec<u8> {
    let s = match m {
        Method::Get => "GET",
        Method::Head => "HEAD",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Delete => "DELETE",
        Method::Connect => "CONNECT",
        Method::Options => "OPTIONS",
        Method::Trace => "TRACE",
        Method::Patch => "PATCH",
        Method::Other(t) => return t.to_vec(),
    };
    s.as_bytes().to_vec()
}

/// Parses a request and returns the owned head plus its length, `Ok(None)` for Partial.
fn owned(buf: &[u8]) -> Result<Option<(Owned, usize)>, H1Error> {
    let mut hs = vec![Header::default(); 128];
    match parse_request(buf, &Limits::default(), &mut hs)? {
        Status::Complete { value, head_len } => Ok(Some((
            Owned {
                method: method_token(&value.method),
                target: value.target.to_vec(),
                version: value.version,
                headers: value
                    .headers
                    .iter()
                    .map(|h| (h.name.to_vec(), h.value.to_vec()))
                    .collect(),
            },
            head_len,
        ))),
        Status::Partial => Ok(None),
    }
}

const METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "PURGE",
];

fn token_strategy() -> impl Strategy<Value = String> {
    "[A-Za-z0-9!#$%&'*+.^_`|~-]{1,20}"
}

fn value_strategy() -> impl Strategy<Value = String> {
    // Starts and ends with a visible character, so the trimmed value equals the generated one.
    "[!-~]([!-~ ]{0,30}[!-~])?"
}

fn target_strategy() -> impl Strategy<Value = String> {
    // Origin-form: visible ASCII except '#'.
    "/[!-\"$-~]{0,40}"
}

/// A valid request as text, and the owned head it must parse back to.
fn request_strategy() -> impl Strategy<Value = (String, Owned)> {
    (
        prop::sample::select(METHODS),
        target_strategy(),
        prop::bool::ANY,
        prop::collection::vec(
            (
                token_strategy(),
                value_strategy(),
                "[ \t]{0,2}",
                "[ \t]{0,2}",
            ),
            0..12,
        ),
        prop::option::of("[a-zA-Z0-9][a-zA-Z0-9._~-]{0,30}(:[0-9]{1,4})?"),
    )
        .prop_map(|(method, target, http11, fields, host)| {
            let version = if http11 {
                Version::Http11
            } else {
                Version::Http10
            };
            let version_text = if http11 { "HTTP/1.1" } else { "HTTP/1.0" };
            let mut text = format!("{method} {target} {version_text}\r\n");
            let mut headers = Vec::new();
            if http11 {
                let host = host.unwrap_or_else(|| "example.com".to_string());
                text.push_str(&format!("Host: {host}\r\n"));
                headers.push((b"Host".to_vec(), host.into_bytes()));
            }
            for (name, value, lead, trail) in fields {
                // A second Host field would be a DuplicateHost error, so skip those.
                if name.eq_ignore_ascii_case("host") {
                    continue;
                }
                text.push_str(&format!("{name}:{lead}{value}{trail}\r\n"));
                headers.push((name.into_bytes(), value.into_bytes()));
            }
            text.push_str("\r\n");
            (
                text,
                Owned {
                    method: method.as_bytes().to_vec(),
                    target: target.into_bytes(),
                    version,
                    headers,
                },
            )
        })
}

/// Splices realistic and hostile HTTP fragments together. Random bytes almost never form a
/// head that gets past the first line, so this generator reaches the deeper rules.
fn soup_strategy() -> impl Strategy<Value = Vec<u8>> {
    let fragments: Vec<&'static [u8]> = vec![
        b"GET ",
        b"POST ",
        b"CONNECT ",
        b"OPTIONS ",
        b"/",
        b"/a?b",
        b"*",
        b" ",
        b"HTTP/1.1",
        b"HTTP/1.0",
        b"HTTP/2.0",
        b"\r\n",
        b"\r\n",
        b"\r\n",
        b"\n",
        b"\r",
        b"Host: a",
        b"host:b",
        b"Content-Length: 5",
        b"Content-Length: 5, 6",
        b"Transfer-Encoding: chunked",
        b"Transfer-Encoding: gzip",
        b": x",
        b" obs",
        b"\t",
        b":",
        b"X-A: \x01",
        b"\x80",
        b"#",
        b"http://h/",
        b"h:443",
        b"0",
        b"5",
        b"a",
        b";b=\"c\"",
        b"\r\n\r\n",
        b"1A\r\nhello\r\n",
    ];
    prop::collection::vec(prop::sample::select(fragments), 0..40).prop_map(|parts| parts.concat())
}

/// Feeds `buf` to the request parser one prefix at a time and checks that every prefix
/// is Partial, or fails with the same error as the whole input.
fn check_request_prefix_consistency(buf: &[u8]) -> Result<(), TestCaseError> {
    let whole = owned(buf);
    for k in 0..=buf.len() {
        let prefix = owned(&buf[..k]);
        match &whole {
            Ok(Some((_, head_len))) => {
                if k < *head_len {
                    prop_assert_eq!(prefix, Ok(None), "prefix {}", k);
                } else {
                    prop_assert_eq!(&prefix, &whole, "prefix {}", k);
                }
            }
            Ok(None) => prop_assert_eq!(prefix, Ok(None), "prefix {}", k),
            Err(e) => match prefix {
                Ok(None) => {}
                Err(pe) => prop_assert_eq!(pe, *e, "prefix {}", k),
                Ok(Some(_)) => {
                    prop_assert!(false, "prefix {} parsed although the whole input fails", k)
                }
            },
        }
    }
    Ok(())
}

/// Decodes `input` one byte per call. Returns the body, whether it finished, or the error.
fn decode_bytewise(input: &[u8]) -> Result<(Vec<u8>, bool), H1Error> {
    let mut dec = ChunkedDecoder::default();
    let mut out = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    for &b in input {
        pending.push(b);
        loop {
            let r = dec.decode(&pending)?;
            if let Some(range) = r.data {
                out.extend_from_slice(&pending[range]);
            }
            pending.drain(..r.consumed);
            if r.done {
                return Ok((out, true));
            }
            if r.consumed == 0 {
                break;
            }
        }
    }
    Ok((out, false))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn soup_requests_are_consistent_at_every_prefix(buf in soup_strategy()) {
        check_request_prefix_consistency(&buf)?;
    }

    #[test]
    fn soup_chunked_bodies_decode_the_same_bytewise(buf in soup_strategy()) {
        let whole = common::decode_all(&buf).map(|(data, done, _)| (data, done));
        let bytewise = decode_bytewise(&buf);
        prop_assert_eq!(bytewise, whole);
    }

    #[test]
    fn generated_valid_requests_parse_back_to_the_same_fields((text, expected) in request_strategy()) {
        let (got, head_len) = owned(text.as_bytes()).unwrap().expect("complete");
        prop_assert_eq!(head_len, text.len());
        prop_assert_eq!(got, expected);
    }

    #[test]
    fn arbitrary_bytes_never_panic_in_request_parser(buf in prop::collection::vec(any::<u8>(), 0..600)) {
        let mut hs = vec![Header::default(); 16];
        let _ = parse_request(&buf, &Limits::default(), &mut hs);
    }

    #[test]
    fn arbitrary_bytes_never_panic_in_response_parser(buf in prop::collection::vec(any::<u8>(), 0..600)) {
        let mut hs = vec![Header::default(); 16];
        let _ = parse_response(&buf, &Limits::default(), &mut hs);
    }

    #[test]
    fn arbitrary_bytes_never_panic_in_body_framing(buf in prop::collection::vec(any::<u8>(), 0..600)) {
        let mut hs = vec![Header::default(); 16];
        if let Ok(Status::Complete { value, .. }) = parse_request(&buf, &Limits::default(), &mut hs) {
            let _ = request_body(&value);
        }
        let mut hs = vec![Header::default(); 16];
        if let Ok(Status::Complete { value, .. }) = parse_response(&buf, &Limits::default(), &mut hs) {
            let _ = response_body(&value, &Method::Get);
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic_in_chunked_decoder(buf in prop::collection::vec(any::<u8>(), 0..600)) {
        let mut dec = ChunkedDecoder::default();
        let mut pos = 0;
        for _ in 0..1000 {
            match dec.decode(&buf[pos..]) {
                Ok(r) => {
                    pos += r.consumed;
                    if r.done || r.consumed == 0 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    #[test]
    fn valid_request_split_at_every_byte_is_partial_then_identical((text, _) in request_strategy()) {
        let buf = text.as_bytes();
        let whole = owned(buf).unwrap().expect("complete");
        for k in 0..=buf.len() {
            let prefix = owned(&buf[..k]);
            if k < whole.1 {
                prop_assert_eq!(prefix, Ok(None), "prefix {}", k);
            } else {
                prop_assert_eq!(prefix, Ok(Some(whole.clone())), "prefix {}", k);
            }
        }
    }

    #[test]
    fn arbitrary_bytes_split_at_every_byte_match_whole_input(buf in prop::collection::vec(any::<u8>(), 0..200)) {
        check_request_prefix_consistency(&buf)?;
    }

    #[test]
    fn chunked_body_decodes_the_same_however_it_is_split(
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..40), 0..6),
        cuts in prop::collection::vec(any::<usize>(), 0..8),
    ) {
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        for c in &chunks {
            wire.extend_from_slice(format!("{:x};e=1\r\n", c.len()).as_bytes());
            wire.extend_from_slice(c);
            wire.extend_from_slice(b"\r\n");
            expected.extend_from_slice(c);
        }
        wire.extend_from_slice(b"0\r\nX-T: v\r\n\r\n");

        let (whole, done, consumed) = common::decode_all(&wire).unwrap();
        prop_assert!(done);
        prop_assert_eq!(consumed, wire.len());
        prop_assert_eq!(&whole, &expected);

        // Feed the wire in segments cut at arbitrary points.
        let mut points: Vec<usize> = cuts.iter().map(|c| c % (wire.len() + 1)).collect();
        points.sort_unstable();
        points.push(wire.len());
        let mut dec = ChunkedDecoder::default();
        let mut out = Vec::new();
        let mut start = 0;
        let mut done_seen = false;
        for end in points {
            let mut pending = &wire[start..end];
            loop {
                let r = dec.decode(pending).unwrap();
                if let Some(range) = r.data {
                    out.extend_from_slice(&pending[range]);
                }
                pending = &pending[r.consumed..];
                if r.done {
                    done_seen = true;
                    break;
                }
                if r.consumed == 0 {
                    break;
                }
            }
            start = end;
        }
        prop_assert!(done_seen);
        prop_assert_eq!(out, expected);
    }
}
