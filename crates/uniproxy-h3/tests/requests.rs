//! Requests and responses between two machines: heads, content, trailers, interim responses,
//! HEAD, content length, resets, refusals, and the graceful shutdown.

use uniproxy_h3::{ErrorCode, Event, SendError, Settings};

use crate::support::*;

fn post(length: Option<usize>) -> Vec<uniproxy_h3::HeaderField> {
    let mut f = fields(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/upload"),
    ]);
    if let Some(n) = length {
        f.push((b"content-length".to_vec(), n.to_string().into_bytes()));
    }
    f
}

fn body_of(events: &[&Event]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in events {
        if let Event::Data { data, .. } = e {
            out.extend_from_slice(data);
        }
    }
    out
}

#[test]
fn a_get_without_content_is_one_request_that_ends_at_once() {
    let mut link = Link::defaults();
    let sid = link.client.open(&pairs(&get_request()), true).expect("open");
    assert_eq!(sid, 0, "the first request stream of a client is 0");
    link.pump();
    let ev = link.server_events_of(sid);
    assert_eq!(ev.len(), 1, "{ev:?}");
    match ev[0] {
        Event::Request {
            headers,
            end_stream,
            ..
        } => {
            assert!(end_stream);
            assert_eq!(headers[0], (b":method".to_vec(), b"GET".to_vec()));
        }
        other => panic!("not a request: {other:?}"),
    }
}

#[test]
fn a_post_with_content_and_trailers_reaches_the_server_in_order() {
    let mut link = Link::defaults();
    let head = post(Some(11));
    let sid = link.client.open(&pairs(&head), false).expect("open");
    link.client.send_data(sid, b"hello ", false).expect("data");
    link.client.send_data(sid, b"world", false).expect("data");
    link.client
        .send_headers(sid, &[(b"x-sum", b"1")], true)
        .expect("trailers");
    link.pump_with(&mut seeded(7));

    let ev = link.server_events_of(sid);
    assert!(matches!(ev[0], Event::Request { end_stream: false, .. }), "{ev:?}");
    assert_eq!(body_of(&ev), b"hello world");
    assert!(matches!(ev.last(), Some(Event::Trailers { .. })), "trailers last: {ev:?}");
    assert!(!link.server.is_closed());
}

#[test]
fn a_response_with_interim_and_final_heads_and_content() {
    let mut link = Link::defaults();
    let sid = link.client.open(&pairs(&get_request()), true).expect("open");
    link.pump();
    link.server
        .send_headers(sid, &[(b":status", b"103"), (b"link", b"</a.css>")], false)
        .expect("interim");
    link.server
        .send_headers(sid, &[(b":status", b"200")], false)
        .expect("final head");
    assert_eq!(link.server.send_data(sid, b"ok", true), Ok(2));
    link.pump_with(&mut seeded(3));

    let ev = link.client_events_of(sid);
    assert!(matches!(ev[0], Event::Response { end_stream: false, .. }), "interim first: {ev:?}");
    assert!(matches!(ev[1], Event::Response { end_stream: false, .. }), "{ev:?}");
    assert_eq!(body_of(&ev), b"ok");
    assert!(matches!(ev.last(), Some(Event::Data { end_stream: true, .. })), "{ev:?}");
}

#[test]
fn a_response_to_head_has_no_content_whatever_its_length_says() {
    let mut link = Link::defaults();
    let head = fields(&[
        (":method", "HEAD"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/big"),
    ]);
    let sid = link.client.open(&pairs(&head), true).expect("open");
    link.pump();
    link.server
        .send_headers(sid, &[(b":status", b"200"), (b"content-length", b"1000000")], true)
        .expect("head only");
    link.pump();
    let ev = link.client_events_of(sid);
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert!(matches!(ev[0], Event::Response { end_stream: true, .. }));
}

/// The machine never sees such content: the transport takes it from its owner.
#[test]
fn content_that_was_announced_arrives_like_any_other() {
    let mut link = Link::defaults();
    let sid = link.client.open(&pairs(&get_request()), true).expect("open");
    link.pump();
    assert_eq!(link.server.announce_data(sid, 5), Err(SendError::HeadersNotSent));
    link.server.send_headers(sid, &[(b":status", b"200"), (b"content-length", b"100007")], false).expect("head");
    link.server.send_data(sid, b"a ", false).expect("data");
    let long = vec![b'x'; 100_000];
    for part in [&b"or b"[..1], &long[..]] {
        let header = link.server.announce_data(sid, part.len()).expect("announced");
        link.server_wrote(sid, header);
        let (first, rest) = part.split_at(part.len() / 3);
        link.server_wrote(sid, first.to_vec());
        link.server_wrote(sid, rest.to_vec());
    }
    link.server.send_data(sid, b"last", false).expect("data");
    link.server.send_data(sid, &[], true).expect("the end");
    link.pump_with(&mut seeded(3));

    let ev = link.client_events_of(sid);
    assert!(body_of(&ev) == [b"a ", &b"o"[..], &long, b"last"].concat());
    assert!(matches!(ev.last(), Some(Event::Data { end_stream: true, .. })), "{:?}", ev.last());
    assert!(link.last_error.is_none() && !link.client.is_closed());
    assert_eq!(link.server.announce_data(sid, 5), Err(SendError::StreamNotOpen));
}

#[test]
fn a_response_to_head_may_not_send_content() {
    let mut link = Link::defaults();
    let head = fields(&[
        (":method", "HEAD"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/"),
    ]);
    let sid = link.client.open(&pairs(&head), true).expect("open");
    link.pump();
    link.server
        .send_headers(sid, &[(b":status", b"200")], false)
        .expect("head");
    assert_eq!(
        link.server.send_data(sid, b"x", false),
        Err(SendError::BodyNotAllowed)
    );
    assert_eq!(link.server.announce_data(sid, 1), Err(SendError::BodyNotAllowed));
}

#[test]
fn content_that_is_longer_than_its_length_resets_the_stream_with_message_error() {
    let mut link = Link::defaults();
    let sid = link.client.open(&pairs(&post(Some(2))), false).expect("open");
    link.client.send_data(sid, b"abc", true).expect("data");
    link.pump();
    let server_reset = link
        .s_events
        .iter()
        .find(|e| matches!(e, Event::Reset { .. }));
    assert!(
        matches!(server_reset, Some(Event::Reset { code, by_peer: false, .. }) if *code == ErrorCode::H3_MESSAGE_ERROR),
        "{:?}",
        link.s_events
    );
    assert!(!link.server.is_closed(), "a stream error does not close the connection");
}

#[test]
fn content_shorter_than_its_length_is_a_message_error_at_the_end() {
    let mut link = Link::defaults();
    let sid = link.client.open(&pairs(&post(Some(5))), false).expect("open");
    link.client.send_data(sid, b"ab", true).expect("data");
    link.pump();
    assert!(link.s_events.iter().any(
        |e| matches!(e, Event::Reset { code, by_peer: false, .. } if *code == ErrorCode::H3_MESSAGE_ERROR)
    ));
}

#[test]
fn a_request_that_ends_before_its_head_is_incomplete() {
    let mut link = Link::defaults();
    let sid = link.client.open(&pairs(&get_request()), true).expect("open");
    // Forget the request that the client queued, and end the stream with nothing on it.
    let mut server = uniproxy_h3::Connection::server(Settings::default());
    feed(&mut server, sid, &[], true, 0).expect("no error for an empty end");
    let mut found = false;
    while let Some(o) = server.poll_output() {
        if let uniproxy_h3::Output::Reset { code, .. } = o {
            assert_eq!(code, ErrorCode::H3_REQUEST_INCOMPLETE);
            found = true;
        }
    }
    assert!(found, "the server resets the response side");
}

#[test]
fn a_reset_by_the_client_reaches_the_server_as_an_event() {
    let mut link = Link::defaults();
    let sid = link.client.open(&pairs(&post(None)), false).expect("open");
    link.pump();
    link.client.send_reset(sid, ErrorCode::H3_REQUEST_CANCELLED).expect("reset");
    link.pump();
    assert!(link.s_events.iter().any(|e| matches!(
        e,
        Event::Reset { stream, code, by_peer: true } if *stream == sid && *code == ErrorCode::H3_REQUEST_CANCELLED
    )));
    assert!(link.server.open_streams() == 0);
}

#[test]
fn a_request_beyond_the_stream_limit_is_refused_and_the_others_run() {
    let server = Settings {
        max_request_streams: 1,
        ..Settings::default()
    };
    let mut link = Link::new(Settings::client(), server);
    let first = link.client.open(&pairs(&post(None)), false).expect("first");
    let second = link.client.open(&pairs(&post(None)), false).expect("second");
    link.pump();
    assert!(link.s_events.iter().any(|e| matches!(e, Event::Request { stream, .. } if *stream == first)));
    assert!(!link.s_events.iter().any(|e| matches!(e, Event::Request { stream, .. } if *stream == second)));
    assert!(link.c_events.iter().any(|e| matches!(
        e,
        Event::Reset { stream, code, by_peer: true } if *stream == second && *code == ErrorCode::H3_REQUEST_REJECTED
    )));
}

#[test]
fn a_head_that_is_too_large_is_answered_with_a_431() {
    let server = Settings {
        max_field_section_size: 100,
        ..Settings::default()
    };
    let mut link = Link::new(Settings::client(), server);
    let mut head = get_request();
    head.push((b"x-big".to_vec(), vec![b'a'; 300]));
    let sid = link.client.open(&pairs(&head), true).expect("the client does not know the limit yet");
    link.pump();
    assert_eq!(link.c_events, [Event::Response { stream: sid, headers: fields(&[(":status", "431")]), end_stream: true }]);
    assert!(!link.s_events.iter().any(|e| matches!(e, Event::Request { .. })));
}

#[test]
fn the_client_knows_the_servers_field_limit_after_settings() {
    let server = Settings {
        max_field_section_size: 100,
        ..Settings::default()
    };
    let mut link = Link::new(Settings::client(), server);
    link.pump();
    let mut head = get_request();
    head.push((b"x-big".to_vec(), vec![b'a'; 300]));
    assert_eq!(
        link.client.open(&pairs(&head), true),
        Err(uniproxy_h3::SendError::FieldSectionTooLarge)
    );
}

#[test]
fn extended_connect_needs_the_server_to_enable_it() {
    let connect = fields(&[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.test"),
        (":path", "/chat"),
    ]);
    let mut plain = Link::defaults();
    plain.pump();
    assert_eq!(plain.client.takes_connect_protocol(), Some(false));
    assert_eq!(
        plain.client.open(&pairs(&connect), false),
        Err(uniproxy_h3::SendError::ProtocolNotEnabled)
    );

    let server = Settings {
        connect_protocol: true,
        ..Settings::default()
    };
    let mut link = Link::new(Settings::client(), server);
    link.pump();
    assert_eq!(link.client.takes_connect_protocol(), Some(true));
    let sid = link.client.open(&pairs(&connect), false).expect("open");
    link.pump();
    assert!(link.s_events.iter().any(|e| matches!(e, Event::Request { stream, .. } if *stream == sid)));
}

#[test]
fn trailers_with_a_pseudo_header_are_refused_by_us_too() {
    let mut link = Link::defaults();
    let sid = link.client.open(&pairs(&post(None)), false).expect("open");
    assert_eq!(
        link.client.send_headers(sid, &[(b":status", b"200")], true),
        Err(uniproxy_h3::SendError::InvalidFields)
    );
}

#[test]
fn a_graceful_shutdown_refuses_the_requests_after_the_last_accepted_one() {
    let mut link = Link::defaults();
    let first = link.client.open(&pairs(&get_request()), true).expect("first");
    link.pump();
    link.server.begin_shutdown();
    link.server.complete_shutdown();
    // Sent before the client learns about the shutdown: refused by the server.
    let late = link.client.open(&pairs(&get_request()), true).expect("sent before the GOAWAY arrived");
    link.pump();

    assert_eq!(first, 0);
    assert_eq!(late, 4);
    let goaways: Vec<u64> = link
        .c_events
        .iter()
        .filter_map(|e| match e {
            Event::GoAway { last_stream_id } => Some(*last_stream_id),
            _ => None,
        })
        .collect();
    assert_eq!(goaways.len(), 2, "{:?}", link.c_events);
    assert!(goaways[0] > goaways[1], "the second GOAWAY lowers the id");
    assert_eq!(goaways[1], 4, "stream 0 was accepted, so the next id is 4");
    assert!(link.c_events.iter().any(|e| matches!(
        e,
        Event::Reset { stream, code, by_peer: true } if *stream == late && *code == ErrorCode::H3_REQUEST_REJECTED
    )));
    assert_eq!(
        link.client.open(&pairs(&get_request()), true),
        Err(uniproxy_h3::SendError::NoCapacity),
        "after GOAWAY a client opens nothing new"
    );
}

#[test]
fn a_peer_stream_opened_by_the_server_is_an_error_for_the_client() {
    let mut client = uniproxy_h3::Connection::client(Settings::client());
    let err = feed(&mut client, 1, b"\x00", false, 0).expect_err("bidirectional from the server");
    assert_eq!(err.code, ErrorCode::H3_STREAM_CREATION_ERROR);
}
