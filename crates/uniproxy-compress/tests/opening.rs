//! Which bodies are opened, and which requests are compressed.

use uniproxy_compress::{Algo, Header, Opening, Policy, Verdict};

fn verdict(always: bool, headers: &[(&str, &str)]) -> Verdict {
    let headers: Vec<Header<'_>> = headers.iter().map(|(n, v)| Header::new(n.as_bytes(), v.as_bytes())).collect();
    Opening { algorithms: vec![Algo::Gzip, Algo::Deflate], always, ratio: None }.of(&headers)
}

#[test]
fn one_known_coding_is_opened() {
    for coding in ["gzip", "GZIP", "x-gzip", " gzip ", "identity, gzip", "gzip,"] {
        assert_eq!(verdict(false, &[("Content-Encoding", coding)]), Verdict::Open(Algo::Gzip), "{coding}");
    }
    assert_eq!(verdict(true, &[("content-encoding", "deflate")]), Verdict::Open(Algo::Deflate));
}

#[test]
fn a_body_without_a_coding_goes_on_whatever_is_wanted() {
    for always in [false, true] {
        for headers in [&[][..], &[("content-encoding", "identity")], &[("content-encoding", "")]] {
            assert_eq!(verdict(always, headers), Verdict::Leave, "{headers:?}");
        }
    }
}

#[test]
fn an_unknown_coding_or_several_go_on_as_they_are_or_are_refused() {
    let several: [&[(&str, &str)]; 4] =
        [&[("content-encoding", "br")], &[("content-encoding", "gzip, br")], &[("content-encoding", "gzip"), ("content-encoding", "gzip")], &[("content-encoding", "gzi")]];
    for headers in several {
        assert_eq!(verdict(false, headers), Verdict::Leave, "{headers:?}");
        assert_eq!(verdict(true, headers), Verdict::Refuse, "{headers:?}");
    }
}

#[test]
fn no_transform_holds_unless_everything_has_to_be_opened() {
    let headers = [("content-encoding", "gzip"), ("cache-control", "public, No-Transform")];
    assert_eq!(verdict(false, &headers), Verdict::Leave);
    assert_eq!(verdict(true, &headers), Verdict::Open(Algo::Gzip));
}

#[test]
fn a_request_is_compressed_when_its_type_and_its_size_are_worth_it() {
    let policy = Policy { requests: Some(Algo::Gzip), ..Policy::default() };
    let ask = |headers: &[(&str, &str)], length| {
        let headers: Vec<Header<'_>> = headers.iter().map(|(n, v)| Header::new(n.as_bytes(), v.as_bytes())).collect();
        policy.for_request(&headers, length)
    };
    let json = ("content-type", "application/json");
    assert_eq!(ask(&[json], Some(5000)), Some(Algo::Gzip));
    assert_eq!(ask(&[json], None), Some(Algo::Gzip), "of a size that nobody knows");
    assert_eq!(ask(&[json], Some(100)), None, "too small");
    assert_eq!(ask(&[("content-type", "image/png")], Some(5000)), None);
    assert_eq!(ask(&[], Some(5000)), None, "of no type");
    assert_eq!(ask(&[json, ("content-encoding", "br")], Some(5000)), None);
    assert_eq!(ask(&[json, ("cache-control", "no-transform")], Some(5000)), None);
    assert_eq!(Policy::default().for_request(&[], None), None);
}
