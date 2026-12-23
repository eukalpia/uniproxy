//! Request paths: escapes, the checks, and the split of the target.
use uniproxy_fcgi::{FcgiError, check_decoded, decode_path, split_target};

fn decode(raw: &[u8]) -> Result<Vec<u8>, FcgiError> {
    let mut out = Vec::new();
    decode_path(raw, &mut out).map(|()| out)
}

#[test]
fn escapes_are_decoded_once() {
    assert_eq!(decode(b"/a%20b/%2Fc%2e%2E").unwrap(), b"/a b//c..", "a segment that only ends in dots is fine");
    assert_eq!(decode(b"/a/%2e%2E/b"), Err(FcgiError::BadPath), "%2e%2E is ..");
    assert_eq!(decode(b"/a%20b/c.php").unwrap(), b"/a b/c.php");
    assert_eq!(decode(b"/x%252e").unwrap(), b"/x%2e", "one decoding only");
    assert_eq!(decode(b"/a+b").unwrap(), b"/a+b", "plus is not a space in a path");
}

#[test]
fn traversal_control_bytes_and_bad_escapes_are_refused() {
    for bad in [&b"/a/../b"[..], b"/..", b"/%2e%2e/etc", b"/a%00b", b"/a%0Ab", b"/a%7Fb", b"/a%2", b"/a%zz", b"relative"] {
        assert_eq!(decode(bad), Err(FcgiError::BadPath), "{:?}", String::from_utf8_lossy(bad));
    }
    assert_eq!(check_decoded(b"/x/..y/z").unwrap(), ());
}

#[test]
fn the_target_is_split_at_the_first_question_mark() {
    assert_eq!(split_target(b"/a?b=1?c"), (&b"/a"[..], Some(&b"b=1?c"[..])));
    assert_eq!(split_target(b"/a"), (&b"/a"[..], None));
    assert_eq!(split_target(b"/a?"), (&b"/a"[..], Some(&b""[..])));
}
