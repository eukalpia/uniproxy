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
