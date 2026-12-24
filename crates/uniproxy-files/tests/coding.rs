//! Choosing a precompressed variant from `Accept-Encoding`.

use uniproxy_files::{Coding, accepted};

const ALL: [Coding; 3] = [Coding::Br, Coding::Zstd, Coding::Gzip];

fn pick(header: &[&str], offered: &[Coding]) -> Vec<Coding> {
    let values: Vec<&[u8]> = header.iter().map(|v| v.as_bytes()).collect();
    accepted(values.into_iter(), offered).iter().collect()
}

#[test]
fn no_header_takes_no_coding() {
    assert_eq!(pick(&[], &ALL), Vec::<Coding>::new());
}

#[test]
fn an_empty_header_takes_no_coding() {
    assert_eq!(pick(&[""], &ALL), Vec::<Coding>::new());
}

#[test]
fn q_values_order_the_codings() {
    let offered = [Coding::Br, Coding::Gzip];
    // identity is named here, so it sets the bar at 0.1 and both codings clear it.
    assert_eq!(pick(&["identity;q=0.1, br;q=0.5, gzip;q=0.9"], &offered), [Coding::Gzip, Coding::Br]);
    // Ties keep the order of what is offered.
    assert_eq!(pick(&["identity;q=0.1, gzip;q=0.9, br;q=0.9"], &offered), [Coding::Br, Coding::Gzip]);
}

#[test]
fn only_the_named_codings_are_taken() {
    assert_eq!(pick(&["gzip"], &ALL), [Coding::Gzip]);
    assert_eq!(pick(&["br, gzip"], &ALL), [Coding::Br, Coding::Gzip]);
}

#[test]
fn star_stands_for_the_rest_and_an_explicit_zero_beats_it() {
    assert_eq!(pick(&["*"], &ALL), ALL.to_vec());
    assert_eq!(pick(&["*;q=0"], &ALL), Vec::<Coding>::new());
    assert_eq!(pick(&["br;q=0, *"], &ALL), [Coding::Zstd, Coding::Gzip]);
}

#[test]
fn q_zero_is_never_taken() {
    assert_eq!(pick(&["gzip;q=0"], &ALL), Vec::<Coding>::new());
}

#[test]
fn identity_sets_the_bar() {
    // It is not named: a client that speaks of gzip alone wants that.
    assert_eq!(pick(&["gzip;q=0.5"], &ALL), [Coding::Gzip]);
    assert_eq!(pick(&["gzip;q=0.5, identity;q=0.9"], &ALL), Vec::<Coding>::new());
    // Refused identity: every coding that is not refused is taken.
    assert_eq!(pick(&["gzip, identity;q=0"], &ALL), [Coding::Gzip]);
    // "*;q=0.2" puts identity at 0.2, and gzip at 0.5 is above it.
    assert_eq!(pick(&["gzip;q=0.5, *;q=0.2"], &ALL), [Coding::Gzip, Coding::Br, Coding::Zstd]);
}

#[test]
fn aliases_and_case() {
    assert_eq!(pick(&["x-gzip"], &ALL), [Coding::Gzip]);
    assert_eq!(pick(&["GZIP;Q=1"], &ALL), [Coding::Gzip]);
    assert_eq!(pick(&["Br"], &ALL), [Coding::Br]);
}

#[test]
fn several_fields_are_one_list() {
    assert_eq!(pick(&["identity;q=0.1", "br;q=0.3", "gzip"], &ALL), [Coding::Gzip, Coding::Br]);
}

#[test]
fn empty_list_elements_are_allowed() {
    assert_eq!(pick(&["gzip,,br"], &ALL), [Coding::Br, Coding::Gzip]);
    assert_eq!(pick(&[" gzip ; q=1 "], &ALL), [Coding::Gzip]);
}

#[test]
fn a_malformed_header_takes_no_coding() {
    for bad in [
        "gzip;foo=1",
        "gzip;q=1.5",
        "gzip;q=0.1234",
        "gzip q=1",
        "gzip;q=0.5;q=0.2",
        "gzip;q=",
        "g zip",
        "gzip;q=-1",
    ] {
        assert_eq!(pick(&[bad], &ALL), Vec::<Coding>::new(), "{bad}");
    }
}

#[test]
fn suffixes_and_tokens_of_the_codings() {
    assert_eq!(Coding::Br.suffix(), ".br");
    assert_eq!(Coding::Zstd.suffix(), ".zst");
    assert_eq!(Coding::Gzip.suffix(), ".gz");
    assert_eq!(Coding::Gzip.token(), "gzip");
}
