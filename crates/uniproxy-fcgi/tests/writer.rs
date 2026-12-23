//! What the proxy writes: BEGIN_REQUEST, PARAMS and STDIN.
use crate::common::{Req, id, read_pairs, records};
use uniproxy_fcgi::{begin_request, end_stdin, stdin_frames};

#[test]
fn begin_request_is_sixteen_bytes_with_the_responder_role() {
    let mut out = Vec::new();
    begin_request(&mut out, id(1), false);
    assert_eq!(out, [1, 1, 0, 1, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    out.clear();
    begin_request(&mut out, id(258), true);
    assert_eq!(&out[2..4], &[1, 2]);
    assert_eq!(out[10], 1, "keep-conn flag");
}

#[test]
fn both_length_forms_are_used_and_records_are_padded_to_eight_bytes() {
    let long = "v".repeat(200);
    let mut out = Vec::new();
    let mut r = Req::get("/a");
    r.headers.clear();
    r.header("X-Foo", &long).write_into(&mut out).unwrap();
    let recs = records(&out);
    assert_eq!(recs.len(), 2, "one PARAMS record and the empty one");
    let body = &recs[0].content;
    assert_eq!(body[0], 10, "name length in one byte");
    assert_eq!(&body[1..5], &[0x80, 0, 0, 200], "value length in four bytes");
    assert_eq!(&body[5..15], b"HTTP_X_FOO");
    assert!(recs[1].content.is_empty());
    assert_eq!(out.len() % 8, 0);
}

#[test]
fn a_pair_split_over_two_records_reads_back_whole() {
    let value = "a".repeat(70_000);
    let mut out = Vec::new();
    Req::get("/a").header("Big", &value).write_into(&mut out).unwrap();
    let recs = records(&out);
    assert_eq!(recs.iter().filter(|r| !r.content.is_empty()).count(), 2);
    let data: Vec<u8> = recs.iter().flat_map(|r| r.content.clone()).collect();
    assert!(read_pairs(&data).contains(&(b"HTTP_BIG".to_vec(), value.into_bytes())));
}

#[test]
fn stdin_frames_cover_the_body_in_records_of_at_most_65535_bytes() {
    let frames: Vec<_> = stdin_frames(id(9), 70_000).collect();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].body, 0..65_535);
    assert_eq!(frames[1].body, 65_535..70_000);
    assert_eq!(frames[0].header, [1, 5, 0, 9, 0xFF, 0xFF, 1, 0]);
    assert_eq!(frames[0].padding, 1);
    assert_eq!(frames[1].padding, 7, "4465 bytes pad to 4472");
    assert_eq!(stdin_frames(id(9), 0).count(), 0);
}

#[test]
fn a_body_is_framed_without_copying_it() {
    let body: Vec<u8> = (0..20u8).collect();
    let mut wire = Vec::new();
    for f in stdin_frames(id(2), body.len()) {
        wire.extend_from_slice(&f.header);
        wire.extend_from_slice(&body[f.body.clone()]);
        wire.extend(std::iter::repeat_n(0, usize::from(f.padding)));
    }
    end_stdin(&mut wire, id(2));
    let recs = records(&wire);
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].content, body);
    assert_eq!(recs[1].content, Vec::<u8>::new());
}
