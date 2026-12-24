//! The answer as a whole: the headers of a variant, the 200 body, and HEAD in the same answer
//! as GET.

use uniproxy_files::{Coding, Content, answer};

use crate::common::{asked, body, found, header};

const FILE: &[u8] = b"0123456789";

#[test]
fn a_variant_has_its_coding_and_vary() {
    let a = answer(&asked(&[]), &found(10, Some(Coding::Br)));
    assert_eq!(a.status, 200);
    assert_eq!(header(&a.headers, "Content-Encoding"), Some("br"));
    assert_eq!(header(&a.headers, "Vary"), Some("Accept-Encoding"));
}

#[test]
fn an_unknown_type_is_octet_stream() {
    let mut f = found(10, None);
    f.content_type = None;
    let a = answer(&asked(&[]), &f);
    assert_eq!(header(&a.headers, "Content-Type"), Some("application/octet-stream"));
}

#[test]
fn an_ok_body_is_the_whole_file() {
    let a = answer(&asked(&[]), &found(10, None));
    assert_eq!(a.content, Content::Stretch { from: 0, len: 10 });
    assert_eq!(body(&a.content, FILE), FILE);
}

#[test]
fn no_header_says_no_vary_when_the_file_does_not_vary() {
    let mut f = found(10, None);
    f.varies = false;
    let a = answer(&asked(&[]), &f);
    assert_eq!(header(&a.headers, "Vary"), None);
}

#[test]
fn an_empty_file_is_an_empty_200() {
    let a = answer(&asked(&[]), &found(0, None));
    assert_eq!(a.status, 200);
    assert_eq!(a.len, 0);
    assert_eq!(a.content, Content::Stretch { from: 0, len: 0 });
}

#[test]
fn a_big_file_keeps_exact_lengths() {
    let big = 10u64 * 1024 * 1024 * 1024 * 1024; // 10 TiB: no allocation, only numbers
    let fields: &[(&[u8], &[u8])] = &[(b"range", b"bytes=-1")];
    let a = answer(&asked(fields), &found(big, None));
    assert_eq!(a.status, 206);
    assert_eq!(a.len, 1);
    assert_eq!(a.content, Content::Stretch { from: big - 1, len: 1 });
    assert_eq!(header(&a.headers, "Content-Range").map(str::to_owned), Some(format!("bytes {}-{}/{}", big - 1, big - 1, big)));
}
