//! The counted limits: frames that cost more than they carry, resets by the peer, resets this
//! side sends, and unknown streams. Each closes the connection with H3_EXCESSIVE_LOAD at the
//! first event past its limit.

use uniproxy_h3::{ErrorCode, Event, Settings};

use crate::support::raw::*;
use crate::support::*;

fn server_after_settings() -> uniproxy_h3::Connection {
    let mut s = uniproxy_h3::Connection::server(Settings::default());
    feed(&mut s, 2, &[&[0x00][..], &frame(SETTINGS_T, &[])].concat(), false, 0)
        .expect("SETTINGS");
    s
}

#[test]
fn empty_frames_are_counted_across_a_window() {
    let mut s = server_after_settings();
    // Unknown frames of zero length on request stream 0: 100 are allowed per second.
    // The zero-length SETTINGS counts too: 99 more make the 100 that are allowed.
    let one = frame(0x21, &[]);
    let many: Vec<u8> = one.iter().copied().cycle().take(one.len() * 99).collect();
    let r = feed(&mut s, 0, &many, false, 0);
    assert!(r.is_ok(), "99 more are within the limit: {r:?}");
    let err = feed(&mut s, 0, &one, false, 0).expect_err("the 101st is past it");
    assert_eq!(err.code, ErrorCode::H3_EXCESSIVE_LOAD);
}

#[test]
fn empty_frames_in_a_new_window_are_allowed_again() {
    let mut s = server_after_settings();
    let one = frame(0x21, &[]);
    let many: Vec<u8> = one.iter().copied().cycle().take(one.len() * 99).collect();
    feed(&mut s, 0, &many, false, 0).expect("within the limit");
    // A later window starts with a fresh count.
    assert!(feed(&mut s, 0, &one, false, 5000).is_ok());
}

#[test]
fn unknown_frames_with_content_are_counted_too() {
    let mut s = server_after_settings();
    let one = frame(0x21, &[1]);
    let mut err = None;
    for _ in 0..200 {
        if let Err(e) = feed(&mut s, 0, &one, false, 0) {
            err = Some(e.code);
            break;
        }
    }
    assert_eq!(err, Some(ErrorCode::H3_EXCESSIVE_LOAD));
}

#[test]
fn a_peer_that_resets_too_fast_is_closed() {
    let client = Settings {
        max_request_streams: 1000,
        ..Settings::client()
    };
    let server = Settings {
        max_request_streams: 1000,
        ..Settings::default()
    };
    let mut link = Link::new(client, server);
    for _ in 0..101 {
        let sid = link
            .client
            .open(&pairs(&get_request()), false)
            .expect("open");
        link.client
            .send_reset(sid, ErrorCode::H3_REQUEST_CANCELLED)
            .expect("reset");
    }
    link.pump();
    assert!(link.server.is_closed(), "the 101st reset in a window closes");
    assert!(link.s_events.iter().any(|e| matches!(
        e,
        Event::ConnectionError { code, .. } if *code == ErrorCode::H3_EXCESSIVE_LOAD
    )));
}

#[test]
fn refusals_are_counted_as_resets_this_side_sends() {
    let server = Settings {
        max_request_streams: 0,
        ..Settings::default()
    };
    let client = Settings {
        max_request_streams: 1000,
        ..Settings::client()
    };
    let mut link = Link::new(client, server);
    for _ in 0..102 {
        link.client
            .open(&pairs(&get_request()), false)
            .expect("the client does not know the limit yet");
    }
    link.pump();
    assert!(link.server.is_closed(), "refusals beyond 100 a window close the connection");
}

#[test]
fn unknown_unidirectional_streams_are_counted() {
    let mut s = server_after_settings();
    let mut err = None;
    // Streams 10, 14, ... of unknown type 0x21: each is stopped, and the 17th in a window is
    // past the limit of 16.
    for k in 0..20u64 {
        if let Err(e) = feed(&mut s, 10 + 4 * k, &[0x21], false, 0) {
            err = Some(e.code);
            break;
        }
    }
    assert_eq!(err, Some(ErrorCode::H3_EXCESSIVE_LOAD));
}

#[test]
fn incomplete_head_times_out_and_releases_resources() {
    let settings = Settings { max_header_block_bytes: 1000, max_collected_bytes: 1500, ..Settings::default() };
    let mut c = uniproxy_h3::Connection::client(Settings::client());
    drain_outputs(&mut c);
    c.open(&pairs(&get_request()), false).unwrap();
    let complete_head: Vec<u8> = drain_outputs(&mut c)
        .into_iter()
        .filter_map(|o| match o {
            uniproxy_h3::Output::Data { stream: 0, data, .. } => Some(data.to_vec()),
            _ => None,
        })
        .flatten()
        .collect();

    let mut s = uniproxy_h3::Connection::server(settings);
    drain_outputs(&mut s);
    // Stream 0: complete request head (still open for body).
    feed(&mut s, 0, &complete_head, false, 100).unwrap();
    assert_eq!(s.open_streams(), 1);
    // Stream 4: partial HEADERS announcing 1000 bytes, stalling after 10 bytes.
    let partial = &frame(HEADERS_T, &[0; 1000])[..10];
    feed(&mut s, 4, partial, false, 1000).unwrap();
    assert_eq!(s.open_streams(), 2);
    // Before head_timeout: stream 4 stays open.
    s.expire_incomplete_heads(10_000, 10_999).unwrap();
    assert_eq!(s.open_streams(), 2);
    // At head_timeout: stream 4 is reset as incomplete while stream 0 continues.
    s.expire_incomplete_heads(10_000, 11_000).unwrap();
    assert_eq!(s.open_streams(), 1);
    assert_eq!(s.glitches(), 1);
    let outs = drain_outputs(&mut s);
    assert!(outs.contains(&uniproxy_h3::Output::Reset { stream: 4, code: ErrorCode::H3_REQUEST_INCOMPLETE }));
    assert!(outs.contains(&uniproxy_h3::Output::StopSending { stream: 4, code: ErrorCode::H3_REQUEST_INCOMPLETE }));
    // Its collecting budget was released: stream 8 can announce another 1000-byte head.
    feed(&mut s, 8, partial, false, 11_000).unwrap();
    assert_eq!(s.open_streams(), 2);
}

#[test]
fn qpack_encoder_stream_flood_is_limited() {
    let mut s = server_after_settings();
    // Stream 6 is a peer QPACK encoder stream (type 0x02), followed by repeated capacity-0 (0x20) instructions.
    let mut payload = vec![0x02];
    payload.extend(std::iter::repeat_n(0x20, 64));
    let err = feed(&mut s, 6, &payload, false, 0).expect_err("QPACK encoder stream flood must close");
    assert_eq!(err.code, ErrorCode::H3_EXCESSIVE_LOAD);
}

#[test]
fn qpack_decoder_stream_flood_is_limited() {
    let mut s = server_after_settings();
    // Stream 10 is a peer QPACK decoder stream (type 0x03), followed by repeated stream cancellations (0x41).
    let mut payload = vec![0x03];
    payload.extend(std::iter::repeat_n(0x41, 300));
    let err = feed(&mut s, 10, &payload, false, 0).expect_err("QPACK decoder stream flood must close");
    assert_eq!(err.code, ErrorCode::H3_EXCESSIVE_LOAD);
}

/// A stream that ends before its type is allowed, and costs as much as one of an unknown type.
#[test]
fn unidirectional_streams_without_a_type_are_counted() {
    for reset in [true, false] {
        let mut s = server_after_settings();
        let last = (0..40u64).find(|k| {
            let id = 10 + 4 * k;
            let gone = if reset { s.on_reset(id, ErrorCode::H3_NO_ERROR, 0) } else { feed(&mut s, id, &[], true, 0).map(drop) };
            gone.is_err()
        });
        assert_eq!(last, Some(16));
        let mut s = server_after_settings();
        for k in 0..40u64 {
            s.on_reset(10 + 4 * k, ErrorCode::H3_NO_ERROR, k * 100).unwrap();
        }
    }
}
