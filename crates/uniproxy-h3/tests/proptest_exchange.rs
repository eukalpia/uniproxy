//! A client and a server exchange requests and responses. The bytes may come in any pieces: the
//! events, per stream, must be the same as when they come whole.

use std::collections::BTreeMap;

use proptest::prelude::*;
use uniproxy_h3::{ErrorCode, Event, HeaderField};

use crate::support::*;

/// One event of a stream, with the piece boundaries of content removed.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Norm {
    Head(Vec<HeaderField>),
    Body(Vec<u8>),
    End,
    Trailers(Vec<HeaderField>),
    Reset(ErrorCode, bool),
}

fn normalize(events: &[Event]) -> BTreeMap<u64, Vec<Norm>> {
    let mut out: BTreeMap<u64, Vec<Norm>> = BTreeMap::new();
    for e in events {
        match e {
            Event::Request { stream, headers, end_stream }
            | Event::Response { stream, headers, end_stream } => {
                let v = out.entry(*stream).or_default();
                v.push(Norm::Head(headers.clone()));
                if *end_stream {
                    v.push(Norm::End);
                }
            }
            Event::Data { stream, data, end_stream } => {
                let v = out.entry(*stream).or_default();
                if !data.is_empty() {
                    match v.last_mut() {
                        Some(Norm::Body(prev)) => prev.extend_from_slice(data),
                        _ => v.push(Norm::Body(data.to_vec())),
                    }
                }
                if *end_stream {
                    v.push(Norm::End);
                }
            }
            Event::Trailers { stream, headers } => {
                out.entry(*stream).or_default().push(Norm::Trailers(headers.clone()));
            }
            Event::Reset { stream, code, by_peer } => {
                out.entry(*stream).or_default().push(Norm::Reset(*code, *by_peer));
            }
            Event::Stopped { .. } | Event::GoAway { .. } | Event::ConnectionError { .. } => {}
        }
    }
    out
}

/// Runs the exchange with the given cut sizes. Returns what each side saw.
fn exchange(bodies: &[Vec<u8>], answers: &[Vec<u8>], cut: &mut dyn FnMut() -> usize) -> (BTreeMap<u64, Vec<Norm>>, BTreeMap<u64, Vec<Norm>>) {
    let mut link = Link::defaults();
    let mut streams = Vec::new();
    for body in bodies {
        let mut head = fields(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.test"),
            (":path", "/x"),
        ]);
        head.push((b"content-length".to_vec(), body.len().to_string().into_bytes()));
        let sid = link.client.open(&pairs(&head), false).expect("open");
        link.client.send_data(sid, body, true).expect("body");
        streams.push(sid);
    }
    link.pump_with(cut);
    // The server answers each request it saw with its body, and a trailer.
    for (i, sid) in streams.iter().enumerate() {
        let answer = &answers[i % answers.len()];
        link.server
            .send_headers(*sid, &[(b":status", b"200")], false)
            .expect("head");
        let mut sent = 0;
        while sent < answer.len() {
            sent += link.server.send_data(*sid, &answer[sent..], false).expect("data");
            link.pump_with(cut);
        }
        link.server
            .send_headers(*sid, &[(b"x-done", b"yes")], true)
            .expect("trailers");
    }
    link.pump_with(cut);
    (normalize(&link.c_events), normalize(&link.s_events))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn the_same_exchange_gives_the_same_events_in_any_pieces(
        bodies in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..2000), 1..5),
        answers in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..2000), 1..3),
        seed in any::<u64>(),
    ) {
        let whole = exchange(&bodies, &answers, &mut || usize::MAX);
        let cut = exchange(&bodies, &answers, &mut seeded(seed));
        prop_assert_eq!(&whole.0, &cut.0, "the client's events");
        prop_assert_eq!(&whole.1, &cut.1, "the server's events");
        // Every request arrived with its whole body.
        for (i, body) in bodies.iter().enumerate() {
            let stream = (i as u64) * 4;
            let got: Vec<u8> = whole.1[&stream]
                .iter()
                .filter_map(|n| match n {
                    Norm::Body(b) => Some(b.clone()),
                    _ => None,
                })
                .flatten()
                .collect();
            prop_assert_eq!(&got, body);
        }
    }
}
