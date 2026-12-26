//! TXT replies from the network are hostile: lengths beyond the message, strings that overrun
//! RDLENGTH, pointers that loop, many strings, long values. Every case gives an error or values,
//! never a panic or a hang.

use uniproxy_dns::{Name, TxtError, TxtQuery};

const ID: u16 = 0x2a2a;
const NAME: &str = "_acme-challenge.example.com";

fn query() -> TxtQuery {
    TxtQuery::new(Name::parse(NAME).unwrap(), ID)
}

fn wire() -> Vec<u8> {
    Name::parse(NAME).unwrap().as_wire().to_vec()
}

/// A reply to the query: the header with `flags` and `rcode`, the question, and `answers` as raw bytes.
fn reply(id: u16, flags: u16, rcode: u8, answers: &[Vec<u8>]) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&(0x8000 | flags | u16::from(rcode)).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&wire());
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    for a in answers {
        out.extend_from_slice(a);
    }
    out
}

/// A TXT record for the name with `rdata` as its RDATA bytes, the length written as given.
fn txt_record(rdata: &[u8], rdlength: u16) -> Vec<u8> {
    let mut out = wire();
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&rdlength.to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

/// RDATA from character strings: a length byte, then the bytes, for each.
fn strings(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.push(p.len() as u8);
        out.extend_from_slice(p);
    }
    out
}

fn record_of(parts: &[&[u8]]) -> Vec<u8> {
    let rdata = strings(parts);
    txt_record(&rdata, rdata.len() as u16)
}

#[test]
fn the_strings_of_a_record_are_joined_and_the_records_come_in_order() {
    let answers = [record_of(&[b"abc", b"def"]), record_of(&[b"xyz"])];
    let values = query().answer(&reply(ID, 0x0100, 0, &answers)).unwrap();
    assert_eq!(values, vec![b"abcdef".to_vec(), b"xyz".to_vec()]);
}

#[test]
fn an_answer_without_txt_records_has_no_values() {
    assert_eq!(query().answer(&reply(ID, 0x0100, 0, &[])).unwrap(), Vec::<Vec<u8>>::new());
}

#[test]
fn a_string_that_runs_past_rdlength_is_malformed() {
    // Length byte 200, three bytes of data, RDLENGTH 4: the string overruns the record.
    let bad = txt_record(&[200, b'a', b'b', b'c'], 4);
    assert_eq!(query().answer(&reply(ID, 0x0100, 0, &[bad])), Err(TxtError::Malformed));
}

#[test]
fn a_record_longer_than_the_message_is_malformed() {
    let bad = txt_record(&[3, b'a', b'b', b'c'], 60_000);
    assert_eq!(query().answer(&reply(ID, 0x0100, 0, &[bad])), Err(TxtError::Malformed));
}

#[test]
fn many_strings_in_one_record_are_ignored_and_the_others_are_kept() {
    let parts: Vec<&[u8]> = (0..100).map(|_| &b"x"[..]).collect();
    let many = record_of(&parts);
    let good = record_of(&[b"keep"]);
    let values = query().answer(&reply(ID, 0x0100, 0, &[many, good])).unwrap();
    assert_eq!(values, vec![b"keep".to_vec()]);
}

#[test]
fn a_compression_loop_in_the_owner_name_is_refused() {
    // The owner is a pointer to itself: offset 12 is where the answer starts in this message.
    let mut bad = vec![0xC0, 0x0C];
    bad.extend_from_slice(&16u16.to_be_bytes());
    bad.extend_from_slice(&1u16.to_be_bytes());
    bad.extend_from_slice(&[0, 0, 0, 60, 0, 1, b'a']);
    assert_eq!(query().answer(&reply(ID, 0x0100, 0, &[bad])), Err(TxtError::Malformed));
}

#[test]
fn a_pointer_that_points_forward_is_refused() {
    let mut bad = vec![0xC0, 0xFF];
    bad.extend_from_slice(&16u16.to_be_bytes());
    bad.extend_from_slice(&1u16.to_be_bytes());
    bad.extend_from_slice(&[0, 0, 0, 60, 0, 1, b'a']);
    assert_eq!(query().answer(&reply(ID, 0x0100, 0, &[bad])), Err(TxtError::Malformed));
}

#[test]
fn a_value_longer_than_the_bound_is_dropped_and_the_count_is_bounded() {
    let big = vec![b'v'; 255];
    let parts: Vec<&[u8]> = (0..20).map(|_| &big[..]).collect(); // 5100 bytes
    let long = record_of(&parts);
    let values = query().answer(&reply(ID, 0x0100, 0, &[long])).unwrap();
    assert!(values.is_empty());
    let many: Vec<Vec<u8>> = (0..100).map(|_| record_of(&[b"a"])).collect();
    assert_eq!(query().answer(&reply(ID, 0x0100, 0, &many)).unwrap().len(), uniproxy_dns::txt::MAX_RECORDS);
}

#[test]
fn a_reply_for_another_query_is_a_mismatch() {
    assert_eq!(query().answer(&reply(ID + 1, 0x0100, 0, &[])), Err(TxtError::Mismatch));
    let not_a_response = {
        let mut r = reply(ID, 0, 0, &[]);
        r[2] &= 0x7f;
        r
    };
    assert_eq!(query().answer(&not_a_response), Err(TxtError::Mismatch));
    let mut other = reply(ID, 0x0100, 0, &[]);
    // The question's type is changed to A: not the question we asked.
    let qtype_at = 12 + wire().len();
    other[qtype_at + 1] = 1;
    assert_eq!(query().answer(&other), Err(TxtError::Mismatch));
}

#[test]
fn truncation_nxdomain_and_server_errors_are_reported_as_such() {
    assert_eq!(query().answer(&reply(ID, 0x0200, 0, &[])), Err(TxtError::Truncated));
    assert_eq!(query().answer(&reply(ID, 0x0100, 3, &[])), Err(TxtError::NoSuchName));
    assert_eq!(query().answer(&reply(ID, 0x0100, 2, &[])), Err(TxtError::Server(2)));
}

/// A record of `owner`, of this type and class.
fn record(owner: &str, rtype: u16, class: u16, rdata: &[u8]) -> Vec<u8> {
    let mut out = Name::parse(owner).unwrap().as_wire().to_vec();
    for n in [rtype, class, 0, 60, rdata.len() as u16] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    out.extend_from_slice(rdata);
    out
}

fn cname(owner: &str, target: &str) -> Vec<u8> {
    record(owner, 5, 1, Name::parse(target).unwrap().as_wire())
}

/// The record that a CA looks up is often an alias of one in a zone made for that (RFC 8555 section 8.4).
#[test]
fn the_values_of_an_alias_are_those_of_what_it_stands_for() {
    let txt = |owner, value: &[u8]| record(owner, 16, 1, &strings(&[value]));
    let ask = |answers: &[Vec<u8>]| query().answer(&reply(ID, 0x0100, 0, answers));
    let alias = [cname(NAME, "a.zone.test"), cname("A.zone.test", "b.zone.test"), txt("b.zone.test", b"value")];
    assert_eq!(ask(&alias), Ok(vec![b"value".to_vec()]));
    // In whatever order they come, and nothing of a name that is not on the way.
    let mixed = [txt("other.test", b"no"), txt("b.zone.test", b"value"), alias[1].clone(), txt(NAME, b"no"), alias[0].clone()];
    assert_eq!(ask(&mixed), Ok(vec![b"value".to_vec()]));
    let around = [cname(NAME, "a.zone.test"), cname("a.zone.test", NAME), txt(NAME, b"no")];
    assert_eq!(ask(&around), Err(TxtError::Malformed));
}

#[test]
fn only_what_is_of_the_internet_counts() {
    let chaos = record(NAME, 16, 3, &strings(&[b"no"]));
    assert_eq!(query().answer(&reply(ID, 0x0100, 0, &[chaos, record_of(&[b"yes"])])), Ok(vec![b"yes".to_vec()]));
    let mut other_class = reply(ID, 0x0100, 0, &[]);
    *other_class.last_mut().unwrap() = 3;
    assert_eq!(query().answer(&other_class), Err(TxtError::Mismatch));
    let notify = reply(ID, 0x2100, 0, &[record_of(&[b"no"])]);
    assert_eq!(query().answer(&notify), Err(TxtError::Mismatch), "not the answer to a query");
}

/// The caller asks again over TCP, so it has to hear of it, wherever the reply was cut.
#[test]
fn a_reply_that_is_cut_within_a_record_is_truncated() {
    let whole = reply(ID, 0x0200, 0, &[record_of(&[b"abcdef"])]);
    for len in whole.len() - 20..=whole.len() {
        assert_eq!(query().answer(&whole[..len]), Err(TxtError::Truncated), "{len}");
    }
}

#[test]
fn garbage_is_malformed_and_never_panics() {
    assert_eq!(query().answer(&[]), Err(TxtError::Malformed));
    assert_eq!(query().answer(&[0; 11]), Err(TxtError::Malformed));
    for n in 12..200u8 {
        let junk: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37).wrapping_add(n)).collect();
        let _ = query().answer(&junk);
    }
}

#[test]
fn the_datagram_asks_for_txt_of_the_name() {
    let d = query().datagram();
    assert_eq!(&d[..2], &ID.to_be_bytes());
    let qtype_at = 12 + wire().len();
    assert_eq!(&d[qtype_at..qtype_at + 2], &16u16.to_be_bytes());
}
