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
