//! How messages and streams end: with full event queues, half way, by either side.

use bytes::Bytes;
use uniproxy_h3::{Connection, ErrorCode, Event, Output, Settings};

use crate::support::raw::*;
use crate::support::*;

const CANCELLED: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;

fn post(length: Option<u64>) -> uniproxy_h3::Fields {
    let mut f = fields(&[(":method", "POST"), (":scheme", "https"), (":authority", "a.test"), (":path", "/")]);
    if let Some(n) = length {
        f.push(b"content-length", n.to_string().as_bytes());
    }
    f
}

/// The bytes of a request as a client sends them.
fn request(head: &uniproxy_h3::Fields, body: &[&[u8]], trailers: bool) -> Vec<u8> {
    let mut c = Connection::client(Settings::client());
    let id = c.open(&pairs(head), false).unwrap();
    for piece in body {
        assert_eq!(c.send_data(id, piece, false), Ok(piece.len()));
    }
    if trailers {
        c.send_headers(id, &[(b"x-sum", b"1")], true).unwrap();
    }
    let sent = drain_outputs(&mut c).into_iter().filter_map(|o| match o {
        Output::Data { stream, data, .. } if stream == id => Some(data),
        _ => None,
    });
    sent.flatten().collect()
}

/// A server that has got `bytes` on stream 0, and what it said about it.
fn served(bytes: &[u8], fin: bool) -> (Connection, Vec<Event>, Vec<Output>) {
    let mut s = Connection::server(Settings::default());
    drain_outputs(&mut s);
    feed(&mut s, 0, bytes, fin, 0).expect("no error of the connection");
    let events = std::iter::from_fn(|| s.poll_event()).collect();
    let outputs = drain_outputs(&mut s);
    (s, events, outputs)
}

fn reset(code: ErrorCode) -> Output {
    Output::Reset { stream: 0, code }
}

fn stop(code: ErrorCode) -> Output {
    Output::StopSending { stream: 0, code }
}

/// Whatever the room for events, all of a request arrives: with its end in the last bytes, or
/// told afterwards.
#[test]
fn the_end_is_not_lost_when_the_events_are_full() {
    let bytes = request(&post(Some(9)), &[b"one", b"two", b"six"], false);
    let with_trailers = request(&post(None), &[b"one", b"two", b"six"], true);
    for max_pending_events in 1..8 {
        for (bytes, end_after) in [(&bytes, false), (&bytes, true), (&with_trailers, false), (&with_trailers, true)] {
            let mut s = Connection::server(Settings { max_pending_events, ..Settings::default() });
            let mut events = Vec::new();
            let mut rest = Bytes::copy_from_slice(bytes);
            while !rest.is_empty() {
                let left = rest.len();
                s.recv(0, &mut rest, !end_after, 0).unwrap();
                assert!(s.pending_events() <= max_pending_events + 2);
                events.extend(std::iter::from_fn(|| s.poll_event()));
                assert!(rest.len() < left, "nothing was taken with no event waiting");
            }
            if end_after {
                // The application has not taken anything since.
                s.recv(0, &mut Bytes::new(), true, 0).unwrap();
                events.extend(std::iter::from_fn(|| s.poll_event()));
            }
            let body: Vec<u8> = events.iter().filter_map(|e| if let Event::Data { data, .. } = e { Some(&data[..]) } else { None }).flatten().copied().collect();
            assert_eq!(body, b"onetwosix");
            let ends = events.iter().filter(|e| matches!(e, Event::Trailers { .. } | Event::Data { end_stream: true, .. })).count();
            assert_eq!(ends, 1, "{max_pending_events} {end_after}: {events:?}");
            assert!(!s.is_closed());
        }
    }
}

/// The end comes while the events are full.
#[test]
fn an_end_alone_is_taken_whatever_waits() {
    let mut s = Connection::server(Settings { max_pending_events: 1, ..Settings::default() });
    let bytes = request(&post(None), &[], false);
    assert_eq!(feed(&mut s, 0, &bytes, false, 0), Ok(bytes.len()));
    assert_eq!(s.pending_events(), 1);
    s.recv(0, &mut Bytes::new(), true, 0).unwrap();
    assert!(matches!(s.poll_event(), Some(Event::Request { end_stream: false, .. })));
    assert!(matches!(s.poll_event(), Some(Event::Data { end_stream: true, .. })));
}

/// The response has no content; what the client sends has nothing to do with it.
#[test]
fn the_content_of_a_request_does_not_depend_on_the_response() {
    let head = post(None);
    let bytes = request(&head, &[b"first", b"second"], false);
    let (mut s, _, _) = served(&bytes[..bytes.len() - 6], false);
    s.send_headers(0, &[(b":status", b"304")], true).unwrap();
    feed(&mut s, 0, &bytes[bytes.len() - 6..], true, 0).unwrap();
    assert!(matches!(s.poll_event(), Some(Event::Data { data, end_stream: true, .. }) if data == "second"[..]));
    let head = head.iter().map(|(n, v)| (n, if n == b":method" { b"HEAD" } else { v })).collect();
    let (_, events, outputs) = served(&request(&head, &[b"odd"], false), true);
    assert!(matches!(&events[1], Event::Data { end_stream: true, .. }), "{events:?}");
    assert_eq!(outputs, []);
}

#[test]
fn trailers_do_not_hide_that_content_is_missing() {
    let (_, events, outputs) = served(&request(&post(Some(10)), &[b"four"], true), true);
    let error = ErrorCode::H3_MESSAGE_ERROR;
    assert_eq!(events.last(), Some(&Event::Reset { stream: 0, code: error, by_peer: false }));
    assert_eq!(outputs, [reset(error), stop(error)]);
    let (_, events, _) = served(&request(&post(Some(4)), &[b"four"], true), true);
    assert!(matches!(events.last(), Some(Event::Trailers { .. })));
}

#[test]
fn a_length_without_content_is_an_error_before_the_application_hears_of_it() {
    let (_, events, outputs) = served(&request(&post(Some(10)), &[], false), true);
    assert_eq!(events, []);
    assert!(outputs.contains(&reset(ErrorCode::H3_MESSAGE_ERROR)));
}

/// A client that resets its request gives up the response too, and the server's half of the
/// stream does not stay open.
#[test]
fn a_reset_ends_both_ways() {
    let (mut s, _, _) = served(&request(&post(None), &[b"half"], false), false);
    s.on_reset(0, CANCELLED, 0).unwrap();
    assert_eq!(s.poll_event(), Some(Event::Reset { stream: 0, code: CANCELLED, by_peer: true }));
    assert_eq!(drain_outputs(&mut s), [reset(CANCELLED)]);
    assert_eq!(s.open_streams(), 0);
    // The response is complete, only the upload goes on.
    let (mut s, _, _) = served(&request(&post(None), &[b"half"], false), false);
    s.send_headers(0, &[(b":status", b"200")], true).unwrap();
    drain_outputs(&mut s);
    s.on_reset(0, CANCELLED, 0).unwrap();
    assert_eq!(drain_outputs(&mut s), []);
}

#[test]
fn a_client_that_does_not_want_the_response_cancels_the_request() {
    for (fin, outputs) in [(true, vec![reset(CANCELLED)]), (false, vec![reset(CANCELLED), stop(CANCELLED)])] {
        let (mut s, _, _) = served(&request(&post(None), &[b"half"], false), fin);
        s.on_stop_sending(0, CANCELLED, 0).unwrap();
        assert_eq!(s.poll_event(), Some(Event::Reset { stream: 0, code: CANCELLED, by_peer: true }));
        assert_eq!(drain_outputs(&mut s), outputs);
        assert_eq!(s.open_streams(), 0);
    }
}

/// RFC 9114 section 4.1: a server may answer without the rest of the request.
#[test]
fn a_response_goes_on_when_the_server_wants_no_more_of_the_request() {
    let mut link = Link::defaults();
    let id = link.client.open(&pairs(&post(None)), false).unwrap();
    link.pump();
    link.server.send_headers(id, &[(b":status", b"413")], false).unwrap();
    link.pump();
    link.client.on_stop_sending(id, ErrorCode::H3_NO_ERROR, 0).unwrap();
    assert_eq!(link.client.poll_event(), Some(Event::Stopped { stream: id, code: ErrorCode::H3_NO_ERROR }));
    assert_eq!(drain_outputs(&mut link.client), [reset(ErrorCode::H3_NO_ERROR)]);
    assert!(link.client.send_data(id, b"more", false).is_err());
    let mut rest = frame(DATA_T, b"too much");
    assert_eq!(feed(&mut link.client, id, &rest, true, 0), Ok(rest.len()));
    assert!(matches!(link.client.poll_event(), Some(Event::Data { data, end_stream: true, .. }) if data == "too much"[..]));
    assert_eq!(link.client.open_streams(), 0);
    rest.clear();
}

/// Giving streams up in the other way costs us as much.
#[test]
fn stopped_responses_count_as_resets() {
    let limit = Settings::default().abuse.peer_resets_per_window;
    let bytes = request(&get_request(), &[], false);
    let mut s = Connection::server(Settings::default());
    for n in 0..=u64::from(limit) {
        feed(&mut s, 4 * n, &bytes, true, 0).unwrap();
        let gone = s.on_stop_sending(4 * n, CANCELLED, 0);
        assert_eq!(gone.is_err(), n == u64::from(limit), "{n}");
    }
    assert!(s.is_closed());
}

/// What is over in one way is ended in the other one only.
#[test]
fn only_open_ways_are_ended() {
    let (mut s, _, _) = served(&request(&post(None), &[b"half"], false), false);
    s.send_headers(0, &[(b":status", b"200")], true).unwrap();
    drain_outputs(&mut s);
    s.send_reset(0, ErrorCode::H3_NO_ERROR).unwrap();
    assert_eq!(drain_outputs(&mut s), [stop(ErrorCode::H3_NO_ERROR)]);
    let (mut s, _, _) = served(&request(&get_request(), &[], false), true);
    s.send_reset(0, ErrorCode::H3_INTERNAL_ERROR).unwrap();
    assert_eq!(drain_outputs(&mut s), [reset(ErrorCode::H3_INTERNAL_ERROR)]);
}

#[test]
fn a_block_that_cannot_be_decoded_ends_the_connection() {
    for block in [&[][..], &[0x02, 0x00, 0x80], &[0x00, 0x00, 0xff]] {
        let mut s = Connection::server(Settings::default());
        let e = feed(&mut s, 0, &frame(HEADERS_T, block), false, 0).unwrap_err();
        assert_eq!(e.code, ErrorCode::QPACK_DECOMPRESSION_FAILED, "{block:?}");
    }
}

/// Requests whose heads do not come to an end hold no more than their share of memory.
#[test]
fn heads_that_wait_for_their_end_are_bounded_together() {
    let settings = Settings { max_header_block_bytes: 1000, max_collected_bytes: 2500, ..Settings::default() };
    let mut s = Connection::server(settings);
    drain_outputs(&mut s);
    let begun = &frame(HEADERS_T, &[0; 1000])[..500];
    for stream in [0, 4, 8] {
        feed(&mut s, stream, begun, false, 0).unwrap();
    }
    let refused = |stream| {
        let code = ErrorCode::H3_REQUEST_REJECTED;
        [Output::Reset { stream, code }, Output::StopSending { stream, code }]
    };
    assert_eq!(drain_outputs(&mut s), refused(8));
    // One that is given up makes room.
    s.on_reset(0, CANCELLED, 0).unwrap();
    assert_eq!(s.poll_event(), None, "nobody knew of it");
    drain_outputs(&mut s);
    feed(&mut s, 12, begun, false, 0).unwrap();
    assert_eq!(drain_outputs(&mut s), []);
}

/// The trailers are the end of a request, also when the end of its stream does not come: the stream does not stay
/// open for it, whichever of the two ways is over first.
#[test]
fn a_stream_does_not_wait_for_its_end_after_the_trailers() {
    let bytes = request(&post(None), &[b"half"], true);
    let trailers_at = request(&post(None), &[b"half"], false).len();
    let answer = |s: &mut Connection| {
        s.send_headers(0, &[(b":status", b"200")], true).unwrap();
        drain_outputs(s)
    };
    let (mut s, events, _) = served(&bytes, false);
    assert!(matches!(events.last(), Some(Event::Trailers { .. })), "{events:?}");
    assert_eq!(s.open_streams(), 1, "the answer is still to come");
    assert_eq!(answer(&mut s).last(), Some(&stop(ErrorCode::H3_NO_ERROR)));
    assert_eq!(s.open_streams(), 0);
    // The answer was first.
    let (mut s, _, _) = served(&bytes[..trailers_at], false);
    answer(&mut s);
    assert_eq!(s.open_streams(), 1, "the body goes on");
    feed(&mut s, 0, &bytes[trailers_at..], false, 0).unwrap();
    assert!(matches!(s.poll_event(), Some(Event::Trailers { .. })));
    assert_eq!(drain_outputs(&mut s), [stop(ErrorCode::H3_NO_ERROR)]);
    assert_eq!((s.open_streams(), s.glitches()), (0, 0));
    // The usual end, a moment later.
    feed(&mut s, 0, &[], true, 0).unwrap();
    assert_eq!((s.open_streams(), s.poll_event()), (0, None));
    // With the end nothing has to be stopped.
    let (mut s, _, _) = served(&bytes, true);
    assert_eq!(answer(&mut s).iter().filter(|o| matches!(o, Output::StopSending { .. })).count(), 0);
    assert_eq!(s.open_streams(), 0);
}

/// Others keep a length in a signed number: what does not fit there is no length, as with HTTP/1.1.
#[test]
fn a_length_that_no_signed_number_holds_is_refused() {
    let (_, events, _) = served(&request(&post(Some(i64::MAX as u64)), &[], false), false);
    assert!(matches!(events[..], [Event::Request { .. }]), "{events:?}");
    for length in [1 << 63, 9_999_999_999_999_999_999] {
        let (_, events, outputs) = served(&request(&post(Some(length)), &[], false), false);
        assert_eq!(events, []);
        assert!(outputs.contains(&reset(ErrorCode::H3_MESSAGE_ERROR)), "{length}");
    }
}

/// A stream is known from its first moment: one that is given up before anything came on it counts as any other.
#[test]
fn a_stream_that_was_only_opened_can_be_given_up() {
    let limit = u64::from(Settings::default().abuse.peer_resets_per_window);
    for stopped in [true, false] {
        let mut s = Connection::server(Settings::default());
        drain_outputs(&mut s);
        for n in 0..=limit {
            feed(&mut s, 4 * n, &[], false, 0).unwrap();
            assert_eq!(s.open_streams(), 1);
            let gone = if stopped { s.on_stop_sending(4 * n, CANCELLED, 0) } else { s.on_reset(4 * n, CANCELLED, 0) };
            assert_eq!(gone.is_err(), n == limit, "{n}");
            assert!(s.poll_event().is_none() || n == limit, "nobody knew of it");
        }
        assert!(s.is_closed());
    }
}

/// In both ways at once it is one that was given up, and one that is over cannot be given up.
#[test]
fn a_stream_counts_once() {
    let limit = u64::from(Settings::default().abuse.peer_resets_per_window);
    let bytes = request(&get_request(), &[], false);
    let mut s = Connection::server(Settings::default());
    for n in 0..limit {
        feed(&mut s, 4 * n, &bytes, false, 0).unwrap();
        s.on_reset(4 * n, CANCELLED, 0).unwrap();
        s.on_stop_sending(4 * n, CANCELLED, 0).unwrap();
        while s.poll_event().is_some() {}
    }
    for n in limit..20 * limit {
        feed(&mut s, 4 * n, &bytes, true, 0).unwrap();
        s.send_headers(4 * n, &[(b":status", b"200")], true).unwrap();
        while s.poll_event().is_some() || s.poll_output().is_some() {}
    }
    for n in limit..20 * limit {
        s.on_stop_sending(4 * n, ErrorCode::H3_NO_ERROR, 0).unwrap();
    }
    assert_eq!((s.is_closed(), s.glitches()), (false, 0));
}

/// The length of a response without content is that of the content it stands for, and has to be a length all the same.
#[test]
fn a_response_without_content_has_a_valid_length_too() {
    for (method, status) in [("HEAD", "200"), ("GET", "204"), ("GET", "304")] {
        for (lengths, fine) in [(&["5"][..], true), (&["5", "5"], true), (&["5x"], false), (&["5", "6"], false)] {
            let mut server = Connection::server(Settings::default());
            let mut client = Connection::client(Settings::client());
            let head = fields(&[(":method", method), (":scheme", "https"), (":authority", "a.test"), (":path", "/")]);
            let id = client.open(&pairs(&head), true).unwrap();
            drain_outputs(&mut client);
            feed(&mut server, id, &request(&head, &[], false), true, 0).unwrap();
            drain_outputs(&mut server);
            let mut answer = fields(&[(":status", status)]);
            lengths.iter().for_each(|n| answer.push(b"content-length", n.as_bytes()));
            server.send_headers(id, &pairs(&answer), true).unwrap();
            let Some(Output::Data { data, .. }) = drain_outputs(&mut server).pop() else { panic!("a head") };
            feed(&mut client, id, &data, true, 0).unwrap();
            let event = client.poll_event();
            assert_eq!(matches!(event, Some(Event::Response { end_stream: true, .. })), fine, "{method} {status} {lengths:?}: {event:?}");
        }
    }
}

/// There is no number after the last one: the GOAWAY names the largest that there is.
#[test]
fn the_last_stream_that_there_can_be_ends_no_shutdown() {
    const LAST: u64 = (1 << 62) - 4;
    let mut s = Connection::server(Settings::default());
    feed(&mut s, LAST, &request(&get_request(), &[], false), true, 0).unwrap();
    s.begin_shutdown();
    drain_outputs(&mut s);
    s.complete_shutdown();
    let [Output::Data { stream: 3, data, fin: false }] = &drain_outputs(&mut s)[..] else { panic!("one GOAWAY") };
    assert_eq!(data[..2], [GOAWAY_T as u8, 8]);
    assert_eq!(data[2..], (LAST | 0b11 << 62).to_be_bytes());
}
