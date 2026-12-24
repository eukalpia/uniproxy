//! The client side: requests, responses, and what a server may and may not do.

use crate::support;
use support::*;

use proptest::prelude::*;
use uniproxy_h2::frame::setting_id;

const HEAD: &[(&[u8], &[u8])] = &[
    (b":method", b"HEAD"),
    (b":scheme", b"http"),
    (b":path", b"/"),
    (b":authority", b"example.test"),
];

/// The server in these tests: frame builders with an HPACK encoder.
type Server = Client;

/// A client that has exchanged SETTINGS with a server whose values are `values`.
fn client(values: &[(u16, u32)]) -> (Connection, Server) {
    let mut conn = Connection::client(Settings::client());
    feed_all(&mut conn, &Server::settings(values)).unwrap();
    take_raw(&mut conn);
    (conn, Server::new())
}

fn reset(stream: u32, code: ErrorCode, by_peer: bool) -> Event {
    Event::Reset { stream, code, by_peer }
}

fn data(stream: u32, data: &[u8], end_stream: bool) -> Event {
    Event::Data { stream, data: data.to_vec(), end_stream }
}

fn response(stream: u32, list: &[(&str, &str)], end_stream: bool) -> Event {
    Event::Response { stream, headers: fields(list), end_stream }
}

#[test]
fn the_preface_comes_first_and_push_is_off() {
    let mut conn = Connection::client(Settings::client());
    conn.open(GET, true).unwrap();
    let wire = take_raw(&mut conn);
    let frames = parse_out(wire.strip_prefix(&PREFACE[..]).expect("the preface"));
    let Out::Settings { ack: false, values } = &frames[0] else { panic!("{frames:?}") };
    assert!(values.contains(&(setting_id::ENABLE_PUSH, 0)));
    assert!(matches!(frames[1], Out::WindowUpdate { stream: 0, .. }));
    assert!(matches!(frames[2], Out::Headers { stream: 1, end_stream: true, .. }), "a request may follow at once");
    // Every stream can fill its window without the connection's running out.
    let s = Settings::client();
    assert!(s.connection_window_size >= s.max_concurrent_streams * s.initial_window_size);
}

#[test]
fn a_request_with_a_body_and_its_response_with_trailers() {
    let (mut conn, mut server) = client(&[]);
    let id = conn.open(POST, false).unwrap();
    assert_eq!(conn.send_data(id, b"hello", false), Ok(5));
    conn.send_headers(id, &[(b"x-sum", b"1")], true).unwrap();
    let out = take_output(&mut conn);
    assert!(matches!(&out[..], [Out::Headers { end_stream: false, .. }, Out::Data { .. }, Out::Headers { end_stream: true, .. }]), "{out:?}");

    let mut wire = server.headers(id, &[(b":status", b"103"), (b"link", b"</a>")], false);
    wire.extend(server.headers(id, &[(b":status", b"200"), (b"x-a", b"b")], false));
    wire.extend(Server::data(id, b"world", false));
    wire.extend(server.headers(id, &[(b"grpc-status", b"0")], true));
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(
        events(&mut conn),
        [
            response(1, &[(":status", "103"), ("link", "</a>")], false),
            response(1, &[(":status", "200"), ("x-a", "b")], false),
            data(1, b"world", false),
            Event::Trailers { stream: 1, headers: fields(&[("grpc-status", "0")]) },
        ]
    );
    assert_eq!(conn.open_streams(), 0);
    assert_eq!(conn.open(GET, true), Ok(3));
}

#[test]
fn a_complete_response_before_the_end_of_the_request() {
    let (mut conn, mut server) = client(&[]);
    let id = conn.open(POST, false).unwrap();
    let mut wire = server.headers(id, &[(b":status", b"413"), (b"content-length", b"0")], true);
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(conn.send_data(id, b"more", false), Ok(4), "the server may go on reading");
    // It may also say that it does not (RFC 9113 8.1).
    wire = Server::rst(id, ErrorCode::NO_ERROR);
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(events(&mut conn)[1..], [reset(1, ErrorCode::NO_ERROR, true)]);
    assert_eq!(conn.send_data(id, b"more", false), Err(SendError::StreamNotOpen));
}

/// What a malformed response costs: its own stream, never the connection.
#[test]
fn malformed_responses_reset_their_stream_only() {
    type Fields<'a> = &'a [(&'a [u8], &'a [u8])];
    let cases: &[(&str, Fields, bool)] = &[
        ("no status", &[(b"x", b"y")], true),
        ("request fields", GET, true),
        ("status of two digits", &[(b":status", b"20")], true),
        ("status below 100", &[(b":status", b"099")], true),
        ("status with a sign", &[(b":status", b"+20")], true),
        ("101", &[(b":status", b"101")], false),
        ("interim that ends the stream", &[(b":status", b"103")], true),
        ("length without a body", &[(b":status", b"200"), (b"content-length", b"5")], true),
        ("two lengths", &[(b":status", b"200"), (b"content-length", b"5"), (b"content-length", b"6")], false),
        ("signed length", &[(b":status", b"200"), (b"content-length", b"+5")], false),
        ("connection field", &[(b":status", b"200"), (b"transfer-encoding", b"chunked")], false),
        ("line break in a value", &[(b":status", b"200"), (b"x", b"a\r\nb: c")], false),
        ("upper case", &[(b":status", b"200"), (b"X-A", b"b")], false),
    ];
    let (mut conn, mut server) = client(&[]);
    for (what, head, end) in cases {
        let id = conn.open(GET, true).unwrap();
        let wire = server.headers(id, head, *end);
        feed_all(&mut conn, &wire).unwrap();
        assert_eq!(events(&mut conn), [reset(id, ErrorCode::PROTOCOL_ERROR, false)], "{what}");
        assert_eq!(rst_code(&take_output(&mut conn), id), Some(PROTOCOL_ERROR), "{what}");
    }
    assert!(conn.capacity() > 0);
}

#[test]
fn a_body_must_have_the_announced_length_and_follow_a_head() {
    let (mut conn, mut server) = client(&[]);
    let short: &[(&[u8], &[u8])] = &[(b":status", b"200"), (b"content-length", b"5")];
    let [a, b, c, d] = std::array::from_fn(|_| conn.open(GET, true).unwrap());
    let mut wire = server.headers(a, short, false);
    wire.extend(Server::data(a, b"123456", false));
    wire.extend(server.headers(b, short, false));
    wire.extend(Server::data(b, b"1234", true));
    wire.extend(Server::data(c, b"no head", false));
    wire.extend(server.headers(d, &[(b":status", b"100")], false));
    wire.extend(Server::data(d, b"interim", false));
    feed_all(&mut conn, &wire).unwrap();
    let got: Vec<Event> = events(&mut conn).into_iter().filter(|e| !matches!(e, Event::Response { .. })).collect();
    assert_eq!(got, [a, b, c, d].map(|id| reset(id, ErrorCode::PROTOCOL_ERROR, false)));
}

/// `content-length` of a HEAD, 204 or 304 response describes a body that does not come.
#[test]
fn responses_without_a_body_may_announce_one_but_not_send_it() {
    let (mut conn, mut server) = client(&[]);
    let [head, not_modified, sends] = [HEAD, GET, HEAD].map(|r| conn.open(r, true).unwrap());
    let mut wire = server.headers(head, &[(b":status", b"200"), (b"content-length", b"5")], true);
    wire.extend(server.headers(not_modified, &[(b":status", b"304"), (b"content-length", b"5")], false));
    wire.extend(Server::data(not_modified, b"", true));
    wire.extend(server.headers(sends, &[(b":status", b"200"), (b"content-length", b"5")], false));
    wire.extend(Server::data(sends, b"12345", true));
    feed_all(&mut conn, &wire).unwrap();
    let resets: Vec<Event> = events(&mut conn).into_iter().filter(|e| matches!(e, Event::Reset { .. })).collect();
    assert_eq!(resets, [reset(sends, ErrorCode::PROTOCOL_ERROR, false)]);
}

/// Frames that a server cannot send in any race end the connection.
#[test]
fn a_server_that_breaks_the_protocol_loses_the_connection() {
    let promise = Server::raw(5, 4, 1, &[0, 0, 0, 2]);
    let cases: &[(&str, Vec<u8>)] = &[
        ("push", promise),
        ("enable push", Server::settings(&[(setting_id::ENABLE_PUSH, 1)])),
        ("head on a stream nobody opened", Server::new().headers(3, RESPONSE_200, true)),
        ("stream of its own", Server::new().headers(2, RESPONSE_200, true)),
        ("data on a stream nobody opened", Server::data(3, b"x", true)),
        ("reset of a stream nobody opened", Server::rst(3, ErrorCode::CANCEL)),
    ];
    for (what, wire) in cases {
        let (mut conn, _) = client(&[]);
        assert_eq!(conn.open(GET, true), Ok(1));
        let e = conn.feed(wire, 0).expect_err(what);
        assert_eq!(e.code, ErrorCode::PROTOCOL_ERROR, "{what}");
        assert_eq!(conn.capacity(), 0, "{what}");
        assert_eq!(conn.open(GET, true), Err(SendError::Closed), "{what}");
    }
    let mut conn = Connection::client(Settings::client());
    assert!(conn.feed(&Server::ping([0; 8]), 0).is_err(), "SETTINGS come first");
}

/// RFC 8441: a client may ask for another protocol once the server has said that it takes that.
#[test]
fn a_stream_for_another_protocol_waits_for_the_word_of_the_server() {
    let ask: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":protocol", b"websocket"), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"example.test")];
    let mut early = Connection::client(Settings::client());
    assert_eq!((early.takes_connect_protocol(), early.open(ask, false)), (None, Err(SendError::InvalidFields)));
    let (mut without, _) = client(&[]);
    assert_eq!((without.takes_connect_protocol(), without.open(ask, false)), (Some(false), Err(SendError::InvalidFields)));
    let (mut conn, mut server) = client(&[(setting_id::ENABLE_CONNECT_PROTOCOL, 1)]);
    // Later SETTINGS that say nothing about it, or take it back, change nothing.
    for values in [&[][..], &[(setting_id::ENABLE_CONNECT_PROTOCOL, 0)]] {
        feed_all(&mut conn, &Server::settings(values)).unwrap();
        assert_eq!(conn.takes_connect_protocol(), Some(true));
    }
    let id = conn.open(ask, false).unwrap();
    assert_eq!(conn.send_data(id, b"up", false), Ok(2));
    let wire = [server.headers(id, &[(b":status", b"200")], false), Server::data(id, b"down", false)].concat();
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(events(&mut conn), [response(id, &[(":status", "200")], false), data(id, b"down", false)]);
}

/// Late frames for a stream that we gave up are normal, and their bytes return to the window.
#[test]
fn a_cancelled_stream_swallows_what_was_on_its_way() {
    let (mut conn, mut server) = client(&[]);
    let id = conn.open(GET, true).unwrap();
    conn.send_reset(id, ErrorCode::CANCEL).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), id), Some(8));
    // More than the whole connection window, so its bytes must come back.
    let window = Settings::client().connection_window_size as usize;
    let mut wire = server.headers(id, &[(b":status", b"200"), (b"x-a", b"b")], false);
    feed_all(&mut conn, &wire).unwrap();
    for _ in 0..window / 16_000 + 10 {
        wire = Server::data(id, &[0; 16_000], false);
        feed_all(&mut conn, &wire).unwrap();
        take_raw(&mut conn);
    }
    assert_eq!(events(&mut conn), []);
    // The header block was decoded although nobody wanted it: the tables still agree.
    let next = conn.open(GET, true).unwrap();
    let wire = server.headers(next, &[(b":status", b"200"), (b"x-a", b"b")], true);
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(events(&mut conn), [response(next, &[(":status", "200"), ("x-a", "b")], true)]);
}

#[test]
fn streams_are_limited_by_both_sides() {
    let (mut conn, mut server) = client(&[(setting_id::MAX_CONCURRENT_STREAMS, 2)]);
    assert_eq!(conn.capacity(), 2);
    assert_eq!((conn.open(GET, true), conn.open(GET, true)), (Ok(1), Ok(3)));
    assert_eq!(conn.open(GET, true), Err(SendError::NoCapacity));
    let wire = server.headers(1, RESPONSE_200, true);
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(conn.capacity(), 1);
    // Lowered below what is open.
    feed_all(&mut conn, &Server::settings(&[(setting_id::MAX_CONCURRENT_STREAMS, 0)])).unwrap();
    assert_eq!(conn.capacity(), 0);
    feed_all(&mut conn, &Server::settings(&[(setting_id::MAX_CONCURRENT_STREAMS, u32::MAX)])).unwrap();
    assert_eq!(conn.capacity(), Settings::client().max_concurrent_streams as usize - 1);
}

/// GOAWAY says which requests were not looked at: those can be sent again elsewhere.
#[test]
fn goaway_refuses_the_streams_above_its_last_one() {
    let (mut conn, mut server) = client(&[]);
    for _ in 0..3 {
        conn.open(GET, true).unwrap();
    }
    // The first of two (RFC 9113 6.8) only announces.
    let mut wire = Server::raw(7, 0, 0, &[0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(events(&mut conn).len(), 1);
    assert_eq!(conn.open(GET, true), Err(SendError::NoCapacity));

    wire = Server::raw(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]);
    wire.extend(server.headers(1, RESPONSE_200, true));
    feed_all(&mut conn, &wire).unwrap();
    let got = events(&mut conn);
    assert_eq!(got[..2], [reset(3, ErrorCode::REFUSED_STREAM, true), reset(5, ErrorCode::REFUSED_STREAM, true)]);
    assert_eq!(got[3], response(1, &[(":status", "200")], true));
    assert_eq!(conn.open_streams(), 0);
}

#[test]
fn our_goaway_names_no_stream_and_lets_the_open_ones_finish() {
    let (mut conn, mut server) = client(&[]);
    conn.open(GET, true).unwrap();
    take_raw(&mut conn);
    conn.go_away(ErrorCode::NO_ERROR);
    conn.go_away(ErrorCode::NO_ERROR);
    assert_eq!(take_output(&mut conn), [Out::GoAway { last_stream_id: 0, code: NO_ERROR }]);
    assert_eq!(conn.open(GET, true), Err(SendError::NoCapacity));
    let wire = server.headers(1, RESPONSE_200, true);
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(events(&mut conn).len(), 1);
}

#[test]
fn requests_that_http2_cannot_carry_are_not_sent() {
    let (mut conn, _) = client(&[(setting_id::MAX_HEADER_LIST_SIZE, 300)]);
    let with = |n: &'static [u8], v: &'static [u8]| [GET, &[(n, v)]].concat();
    for (bad, why) in [
        (with(b"connection", b"close"), SendError::InvalidFields),
        (with(b"x", b"a\nb"), SendError::InvalidFields),
        (with(b"X-A", b"b"), SendError::InvalidFields),
        (with(b"x", &[b'a'; 300]), SendError::HeaderListTooLarge),
        (GET[1..].to_vec(), SendError::InvalidFields),
    ] {
        assert_eq!(conn.open(&bad, true), Err(why));
    }
    assert_eq!(take_raw(&mut conn), b"");
    assert_eq!(conn.open(GET, true), Ok(1), "a refused request uses no stream id");
}

#[test]
fn a_ping_waits_for_its_own_answer() {
    let (mut c, mut s) = (Connection::client(Settings::client()), Connection::server(Settings::default()));
    let (mut to_s, mut to_c) = (Vec::new(), Vec::new());
    let mut talk = |c: &mut Connection, s: &mut Connection| {
        while carry(c, s, usize::MAX, &mut to_s) | carry(s, c, usize::MAX, &mut to_c) {}
    };
    talk(&mut c, &mut s);
    for _ in 0..2 {
        c.ping();
        c.ping();
        assert!(c.awaits_answer() && !s.awaits_answer());
        c.feed(&Server::raw(6, 1, 0, b"whatever"), 0).unwrap();
        assert!(c.awaits_answer(), "that was the answer to something else");
        talk(&mut c, &mut s);
        assert!(!c.awaits_answer());
    }
    s.ping();
    talk(&mut c, &mut s);
    assert!(!s.awaits_answer());
    c.go_away(ErrorCode::INTERNAL_ERROR);
    c.ping();
    assert!(!c.awaits_answer(), "nobody is asked on a closed connection");
}

/// Moves up to `n` bytes of output from one side to the other. Returns whether anything moved.
fn carry(from: &mut Connection, to: &mut Connection, n: usize, held: &mut Vec<u8>) -> bool {
    let out = from.pending_output();
    let n = n.min(out.len());
    held.extend_from_slice(&out[..n]);
    from.consume_output(n);
    let used = to.feed(held, 0).expect("both sides keep to the protocol");
    held.drain(..used);
    n + used > 0
}

/// What is left to send on a stream, and what has come.
#[derive(Default, Clone)]
struct Side {
    send: Vec<u8>,
    ended: bool,
    got: Vec<u8>,
    complete: bool,
}

impl Side {
    fn pump(&mut self, conn: &mut Connection, id: u32) {
        if self.ended {
            return;
        }
        let n = conn.send_data(id, &self.send, true).unwrap();
        self.send.drain(..n);
        self.ended = self.send.is_empty();
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    /// Our client against our server: whatever the windows and however the bytes are cut, every
    /// body arrives, and nothing is left behind.
    #[test]
    fn both_sides_understand_each_other(
        bodies in prop::collection::vec((0usize..200_000, 0usize..200_000), 1..12),
        cuts in prop::collection::vec(1usize..40_000, 1..20),
        // Small ones often: a peer goes by the window of the RFC until it has heard of ours.
        windows in (prop_oneof![1u32..5_000, 1u32..200_000], prop_oneof![1u32..5_000, 1u32..200_000]),
    ) {
        let mut c = Connection::client(Settings { initial_window_size: windows.0, ..Settings::client() });
        let mut s = Connection::server(Settings { initial_window_size: windows.1, ..Settings::default() });
        let body = |n: usize, seed: usize| (0..n).map(|i| (i * 7 + seed) as u8).collect::<Vec<u8>>();
        let mut asked: Vec<Side> = bodies.iter().map(|b| Side { send: body(b.0, 1), ..Side::default() }).collect();
        let mut answered: Vec<Side> = bodies.iter().map(|b| Side { send: body(b.1, 2), ..Side::default() }).collect();
        for _ in &bodies {
            c.open(POST, false).unwrap();
        }
        let index = |id: u32| (id as usize - 1) / 2;
        let (mut to_s, mut to_c) = (Vec::new(), Vec::new());
        let mut cuts = cuts.iter().cycle().copied();
        let mut quiet = 0;
        while quiet < 3 {
            let mut moved = carry(&mut c, &mut s, cuts.next().unwrap(), &mut to_s);
            moved |= carry(&mut s, &mut c, cuts.next().unwrap(), &mut to_c);
            for ev in events(&mut s) {
                match ev {
                    Event::Request { stream, .. } => s.send_headers(stream, RESPONSE_200, false).unwrap(),
                    Event::Data { stream, data, end_stream } => {
                        answered[index(stream)].got.extend(data);
                        answered[index(stream)].complete |= end_stream;
                    }
                    Event::Writable { .. } => {}
                    other => prop_assert!(false, "{other:?}"),
                }
            }
            for ev in events(&mut c) {
                match ev {
                    Event::Data { stream, data, end_stream } => {
                        asked[index(stream)].got.extend(data);
                        asked[index(stream)].complete |= end_stream;
                    }
                    Event::Response { .. } | Event::Writable { .. } => {}
                    other => prop_assert!(false, "{other:?}"),
                }
            }
            for i in 0..bodies.len() {
                let id = 2 * i as u32 + 1;
                asked[i].pump(&mut c, id);
                if s.open_streams() > 0 && !answered[i].ended && s.send_data(id, b"", false).is_ok() {
                    answered[i].pump(&mut s, id);
                }
            }
            quiet = if moved { 0 } else { quiet + 1 };
        }
        for (i, b) in bodies.iter().enumerate() {
            prop_assert!(asked[i].complete && answered[i].complete);
            prop_assert_eq!(&asked[i].got, &body(b.1, 2));
            prop_assert_eq!(&answered[i].got, &body(b.0, 1));
        }
        prop_assert_eq!((c.open_streams(), s.open_streams()), (0, 0));
    }

    /// Whatever a server sends, the client neither panics nor grows without limit.
    #[test]
    fn arbitrary_frames_from_a_server_never_panic(
        frames in prop::collection::vec((0u8..=10, any::<u8>(), 0u32..=7, prop::collection::vec(any::<u8>(), 0..48)), 0..120),
    ) {
        let (mut conn, _) = client(&[]);
        for _ in 0..3 {
            conn.open(POST, false).unwrap();
        }
        for (ty, flags, id, payload) in frames {
            if conn.feed(&Server::raw(ty, flags, id, &payload), 0).is_err() {
                prop_assert!(conn.is_closed() && conn.capacity() == 0);
                break;
            }
            events(&mut conn);
            take_raw(&mut conn);
        }
        prop_assert!(conn.open_streams() <= 3);
    }
}
