//! `json_query` parses what it is given into a tree in memory. The input is bounded, and so is
//! the nesting, so that a body of a few megabytes cannot take many times that much memory.

use std::borrow::Cow;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_acl::sample::Sample;

fn query(doc: Vec<u8>, path: &str) -> Option<Sample<'static>> {
    let ctx = TestCtx { vars: vec![("txn.j".to_owned(), Sample::Bin(Cow::Owned(doc)))], ..TestCtx::default() };
    let e = AclSet::new().expr(&format!("var(txn.j),json_query('{path}')")).expect("compiles");
    e.eval(&ctx, &mut Scratch::default()).map(|v| v.into_owned())
}

#[test]
fn a_small_document_is_read() {
    assert_eq!(query(br#"{"a":[1,2]}"#.to_vec(), "$.a[1]"), Some(Sample::Str(Cow::Owned(b"2".to_vec()))));
}

#[test]
fn a_document_beyond_the_size_limit_gives_no_value() {
    // Valid JSON all the way: the size is what is refused, not the syntax.
    let mut doc = br#"{"a":1,"pad":["#.to_vec();
    for _ in 0..(1 << 20) {
        doc.extend_from_slice(b"1,");
    }
    doc.extend_from_slice(b"1]}");
    assert!(serde_json::from_slice::<serde_json::Value>(&doc).is_ok());
    assert_eq!(query(doc, "$.a"), None);
}

#[test]
fn a_deep_document_gives_no_value_and_no_overflow() {
    let mut doc = vec![b'['; 100_000];
    doc.extend(std::iter::repeat_n(b']', 100_000));
    assert_eq!(query(doc, "$[0]"), None);
}
