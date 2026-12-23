//! The CGI response head (RFC 3875 section 6): what becomes the status and the fields.
use uniproxy_fcgi::{FcgiError, Header, Status, parse_cgi_head};

const MAX: usize = 8192;

/// (status, reason, fields, head length) of a parsed head.
type Parsed = (u16, Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>, usize);

/// Parses a complete head and returns (status, reason, fields, head length).
fn head(buf: &[u8]) -> Result<Parsed, FcgiError> {
    let mut slots = [Header::default(); 16];
    match parse_cgi_head(buf, MAX, &mut slots)? {
        Status::Complete { value, head_len } => Ok((
            value.status,
            value.reason.to_vec(),
            value.headers.iter().map(|h| (h.name.to_vec(), h.value.to_vec())).collect(),
            head_len,
        )),
        Status::Partial => panic!("expected a complete head"),
    }
}

#[test]
fn status_is_taken_out_and_the_other_fields_stay() {
    let (code, reason, fields, len) = head(b"Status: 404 Not Found\r\nContent-Type: text/html\r\n\r\nbody").unwrap();
    assert_eq!(code, 404);
    assert_eq!(reason, b"Not Found");
    assert_eq!(fields, vec![(b"Content-Type".to_vec(), b"text/html".to_vec())]);
    assert_eq!(len, 50, "the body starts after the empty line");
}

#[test]
fn lf_only_lines_are_accepted() {
    let (code, _, fields, _) = head(b"Content-Type: text/plain\nX-A:  1 \n\n").unwrap();
    assert_eq!(code, 200);
    assert_eq!(fields, vec![(b"Content-Type".to_vec(), b"text/plain".to_vec()), (b"X-A".to_vec(), b"1".to_vec())]);
}

#[test]
fn no_status_is_200_and_a_location_without_status_is_302() {
    assert_eq!(head(b"Content-Type: x\r\n\r\n").unwrap().0, 200);
    let (code, reason, _, _) = head(b"Location: https://example.org/\r\n\r\n").unwrap();
    assert_eq!((code, reason.as_slice()), (302, &b"Found"[..]));
    let (code, _, _, _) = head(b"Location: /local\r\nStatus: 301 Moved\r\n\r\n").unwrap();
    assert_eq!(code, 301, "an explicit status wins");
}

#[test]
fn a_status_without_reason_is_accepted() {
    let (code, reason, _, _) = head(b"Status: 503\r\n\r\n").unwrap();
    assert_eq!((code, reason.as_slice()), (503, &b""[..]));
}

#[test]
fn an_unfinished_head_is_partial_until_the_empty_line_arrives() {
    let mut slots = [Header::default(); 4];
    assert_eq!(parse_cgi_head(b"Content-Type: x\r\n", MAX, &mut slots), Ok(Status::Partial));
    assert_eq!(parse_cgi_head(b"Content-Type: x\r\n\r", MAX, &mut slots), Ok(Status::Partial));
}

#[test]
fn a_head_with_no_end_within_the_limit_is_too_large() {
    let mut slots = [Header::default(); 4];
    let long = vec![b'a'; 100];
    let mut buf = b"X: ".to_vec();
    buf.extend_from_slice(&long);
    assert_eq!(parse_cgi_head(&buf, 50, &mut slots), Err(FcgiError::CgiHeadTooLarge));
}

#[test]
fn too_many_fields_for_the_slots_is_an_error() {
    let mut slots = [Header::default(); 1];
    assert_eq!(parse_cgi_head(b"A: 1\r\nB: 2\r\n\r\n", MAX, &mut slots), Err(FcgiError::TooManyHeaders));
}

#[test]
fn values_that_could_split_the_response_are_refused() {
    for bad in [
        &b"X: a\rb\r\n\r\n"[..],     // bare CR
        b"X: a\0b\r\n\r\n",          // NUL
        b"X: a\x01b\r\n\r\n",        // other control byte
        b"X: a\x7fb\r\n\r\n",        // DEL
        b"X: a\r\n folded\r\n\r\n",  // continuation line
        b"X Y: a\r\n\r\n",           // space in a name
        b"X\r\n\r\n",                // no colon
        b": a\r\n\r\n",              // empty name
        b"Status: 99 x\r\n\r\n",
        b"Status: 101 Switching Protocols\r\n\r\n", // an application cannot switch
        b"Status: 2xx\r\n\r\n",      // not digits
        b"Status: 200x\r\n\r\n",     // no space after the code
        b"Status: 200\r\nStatus: 500\r\n\r\n", // twice
    ] {
        assert_eq!(head(bad).unwrap_err(), FcgiError::BadCgiHead, "{:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn a_line_ending_in_bare_lf_inside_a_value_cannot_hide_a_field() {
    // The first LF ends the field; the second line is the name of a field, not a value of it.
    let (_, _, fields, _) = head(b"X: a\nY: b\n\n").unwrap();
    assert_eq!(fields.len(), 2);
}
