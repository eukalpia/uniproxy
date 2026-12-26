//! Stream table: concurrency limit, HPACK sync for refused streams, responses,
//! CONTINUATION on output, and graceful and immediate shutdown.

use crate::support;
use support::*;

fn server() -> (Connection, Client) {
    let mut conn = Connection::server(Settings::default());
    handshake(&mut conn);
    (conn, Client::new())
}

fn open_request(conn: &mut Connection, client: &mut Client, stream: u32) {
    feed_all(conn, &client.headers(stream, GET, false)).unwrap();
}

#[test]
fn one_hundred_streams_are_accepted_and_the_101st_is_refused() {
    let (mut conn, mut client) = server();
    let mut wire = Vec::new();
    for i in 0..100u32 {
        wire.extend(client.headers(1 + 2 * i, GET, false));
    }
    feed_all(&mut conn, &wire).unwrap();
    assert_eq!(conn.open_streams(), 100);
    assert_eq!(events(&mut conn).len(), 100);

    feed_all(&mut conn, &client.headers(201, GET, false)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 201), Some(REFUSED_STREAM));
    assert!(
        events(&mut conn)
            .iter()
            .all(|e| !matches!(e, Event::Request { stream: 201, .. }))
    );
    assert_eq!(conn.open_streams(), 100);
    assert!(!conn.is_closed());
}

#[test]
fn refused_stream_block_is_still_decoded_so_hpack_stays_in_sync() {
    let (mut conn, mut client) = server();
    let mut wire = Vec::new();
    for i in 0..100u32 {
        wire.extend(client.headers(1 + 2 * i, GET, false));
    }
    feed_all(&mut conn, &wire).unwrap();
    events(&mut conn);

    // The refused stream adds "x-a" to the shared dynamic table.
    let refused: &[(&[u8], &[u8])] = &[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/refused"),
        (b":authority", b"example.test"),
        (b"x-a", b"1"),
    ];
    feed_all(&mut conn, &client.headers(201, refused, true)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 201), Some(REFUSED_STREAM));

    // Free a slot: finish stream 1 on both sides.
    feed_all(&mut conn, &Client::data(1, &[], true)).unwrap();
    conn.send_headers(1, RESPONSE_200, true).unwrap();
    take_output(&mut conn);
    assert_eq!(conn.open_streams(), 99);

    // Stream 203 refers to "x-a" by its dynamic index. This only decodes if
    // the server decoded the refused block.
    feed_all(
        &mut conn,
        &client.headers(
            203,
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":path", b"/"),
                (b"x-a", b"1"),
            ],
            true,
        ),
    )
    .unwrap();
    let Some(Event::Request { headers, .. }) = events(&mut conn).pop() else {
        panic!("stream 203 must be a request");
    };
    assert_eq!(headers.get(b"x-a"), Some(&b"1"[..]));
}

#[test]
fn finished_stream_frees_its_slot() {
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    feed_all(&mut conn, &Client::data(1, &[], true)).unwrap();
    conn.send_headers(1, RESPONSE_200, true).unwrap();
    assert_eq!(conn.open_streams(), 0);
    take_output(&mut conn);
}

#[test]
fn response_headers_decode_at_the_client() {
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    conn.send_headers(
        1,
        &[(b":status", b"200"), (b"content-type", b"text/plain")],
        false,
    )
    .unwrap();
    let out = take_output(&mut conn);
    let Out::Headers {
        stream,
        end_stream,
        end_headers,
        block,
    } = &out[0]
    else {
        panic!("HEADERS expected, got {out:?}");
    };
    assert_eq!((*stream, *end_stream, *end_headers), (1, false, true));
    assert_eq!(
        client.decode(block),
        vec![
            (b":status".to_vec(), b"200".to_vec()),
            (b"content-type".to_vec(), b"text/plain".to_vec()),
        ]
    );
}

#[test]
fn large_response_headers_are_split_into_continuation_frames() {
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    // Huffman codes 'h' in 5 bits: three 9000-byte fields code to about 16875
    // bytes, more than one 16384-byte frame. Each field fits the client's limit.
    let big = vec![b'h'; 9_000];
    conn.send_headers(
        1,
        &[
            (b":status", b"200"),
            (b"x-a", &big),
            (b"x-b", &big),
            (b"x-c", &big),
        ],
        true,
    )
    .unwrap();
    let out = take_output(&mut conn);
    assert!(matches!(
        out[0],
        Out::Headers {
            end_headers: false,
            end_stream: true,
            ..
        }
    ));
    let Out::Continuation {
        end_headers: true, ..
    } = out[1]
    else {
        panic!("CONTINUATION with END_HEADERS expected, got {out:?}");
    };
    let mut block = Vec::new();
    for o in &out {
        match o {
            Out::Headers { block: b, .. } | Out::Continuation { block: b, .. } => block.extend(b),
            _ => {}
        }
    }
    let decoded = client.decode(&block);
    assert_eq!(decoded.len(), 4);
    assert_eq!(decoded[3], (b"x-c".to_vec(), big));
}

#[test]
fn invalid_response_fields_are_refused_before_encoding() {
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    let upper = conn.send_headers(1, &[(b":status", b"200"), (b"X-Up", b"1")], false);
    assert_eq!(upper, Err(SendError::InvalidFields));
    let hop = conn.send_headers(1, &[(b":status", b"200"), (b"connection", b"close")], false);
    assert_eq!(hop, Err(SendError::InvalidFields));
    let request_pseudo = conn.send_headers(1, &[(b":method", b"GET")], false);
    assert_eq!(request_pseudo, Err(SendError::InvalidFields));
    assert!(
        take_output(&mut conn)
            .iter()
            .all(|o| !matches!(o, Out::Headers { .. }))
    );
}

#[test]
fn trailers_must_end_the_stream() {
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    conn.send_headers(1, RESPONSE_200, false).unwrap();
    assert_eq!(
        conn.send_headers(1, &[(b"x-t", b"1")], false),
        Err(SendError::TrailersMustEndStream)
    );
    conn.send_headers(1, &[(b"x-t", b"1")], true).unwrap();
}

#[test]
fn interim_responses_come_before_the_answer_and_do_not_end_the_stream() {
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    conn.send_headers(1, &[(b":status", b"103"), (b"link", b"</a.css>")], false).unwrap();
    conn.send_headers(1, &[(b":status", b"103"), (b"link", b"</b.js>")], false).unwrap();
    conn.send_headers(1, RESPONSE_200, false).unwrap();
    // The answer is not trailers: no end of stream is asked of it, and an interim one cannot
    // end the stream or come after the answer.
    assert_eq!(conn.send_headers(1, &[(b":status", b"103")], true), Err(SendError::InvalidFields));
    assert_eq!(conn.send_headers(1, &[(b":status", b"103")], false), Err(SendError::InvalidFields));
    let out = take_output(&mut conn);
    type Head = (bool, Vec<(Vec<u8>, Vec<u8>)>);
    let heads: Vec<Head> = out
        .iter()
        .map(|o| {
            let Out::Headers { end_stream, block, .. } = o else { panic!("HEADERS expected, got {o:?}") };
            (*end_stream, client.decode(block))
        })
        .collect();
    assert_eq!(heads.len(), 3, "the two interim heads and the answer");
    assert_eq!(heads[0], (false, vec![(b":status".to_vec(), b"103".to_vec()), (b"link".to_vec(), b"</a.css>".to_vec())]));
    assert_eq!(heads[1].1[0], (b":status".to_vec(), b"103".to_vec()));
    assert!(!heads[2].0, "the answer does not end the stream here");
    assert_eq!(heads[2].1[0], (b":status".to_vec(), b"200".to_vec()));
}

/// RFC 9113 section 8.6: there is no other protocol to go on with.
#[test]
fn a_101_is_not_sent() {
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    assert_eq!(conn.send_headers(1, &[(b":status", b"101")], false), Err(SendError::InvalidFields));
    assert_eq!(take_output(&mut conn), []);
    conn.send_headers(1, RESPONSE_200, true).unwrap();
}

#[test]
fn unknown_stream_cannot_be_sent_on() {
    let (mut conn, _client) = server();
    assert_eq!(
        conn.send_headers(99, RESPONSE_200, true),
        Err(SendError::StreamNotOpen)
    );
    assert_eq!(
        conn.send_data(99, b"x", true),
        Err(SendError::StreamNotOpen)
    );
}

#[test]
fn data_before_response_headers_is_rejected() {
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    assert_eq!(
        conn.send_data(1, b"x", true),
        Err(SendError::HeadersNotSent)
    );
}

#[test]
fn graceful_go_away_lets_in_flight_streams_finish() {
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    take_output(&mut conn);

    conn.go_away(ErrorCode::NO_ERROR);
    let out = take_output(&mut conn);
    assert!(out.contains(&Out::GoAway {
        last_stream_id: 0x7fff_ffff,
        code: NO_ERROR
    }));
    let opaque = out
        .iter()
        .find_map(|o| match o {
            Out::Ping { ack: false, opaque } => Some(*opaque),
            _ => None,
        })
        .expect("graceful shutdown sends a PING");

    // The in-flight stream can still answer.
    conn.send_headers(1, RESPONSE_200, true).unwrap();
    take_output(&mut conn);

    // The client answers the PING: the final GOAWAY names the last stream.
    feed_all(
        &mut conn,
        &Client::raw(
            uniproxy_h2::frame::frame_type::PING,
            uniproxy_h2::frame::flags::ACK,
            0,
            &opaque,
        ),
    )
    .unwrap();
    assert_eq!(
        take_output(&mut conn),
        vec![Out::GoAway {
            last_stream_id: 1,
            code: NO_ERROR
        }]
    );

    // A stream opened after the final GOAWAY is refused.
    feed_all(&mut conn, &client.headers(3, GET, true)).unwrap();
    assert_eq!(rst_code(&take_output(&mut conn), 3), Some(REFUSED_STREAM));
    assert!(
        !conn.is_closed(),
        "graceful shutdown does not close at once"
    );
}

#[test]
fn error_go_away_closes_at_once() {
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    take_output(&mut conn);
    conn.go_away(ErrorCode::ENHANCE_YOUR_CALM);
    assert_eq!(
        take_output(&mut conn),
        vec![Out::GoAway {
            last_stream_id: 1,
            code: ENHANCE_YOUR_CALM
        }]
    );
    assert!(conn.is_closed());
    assert_eq!(
        conn.send_headers(1, RESPONSE_200, true),
        Err(SendError::Closed)
    );
    assert!(conn.feed(&[0; 9], 0).is_err());
}

#[test]
fn goaway_last_stream_id_never_increases() {
    // After a graceful GOAWAY(1), a later connection error must still say 1,
    // even though stream 3 was seen in between (RFC 9113 6.8).
    let (mut conn, mut client) = server();
    open_request(&mut conn, &mut client, 1);
    conn.go_away(ErrorCode::NO_ERROR);
    let opaque = take_output(&mut conn)
        .iter()
        .find_map(|o| match o {
            Out::Ping { ack: false, opaque } => Some(*opaque),
            _ => None,
        })
        .unwrap();
    feed_all(
        &mut conn,
        &Client::raw(
            uniproxy_h2::frame::frame_type::PING,
            uniproxy_h2::frame::flags::ACK,
            0,
            &opaque,
        ),
    )
    .unwrap();
    assert_eq!(
        take_output(&mut conn),
        vec![Out::GoAway {
            last_stream_id: 1,
            code: NO_ERROR
        }]
    );

    feed_all(&mut conn, &client.headers(3, GET, true)).unwrap();
    take_output(&mut conn);
    // A PUSH_PROMISE from the client is a connection error.
    let mut wire = Vec::new();
    uniproxy_h2::frame::encode_push_promise(&mut wire, 1, true, 2, &[0x82]).unwrap();
    assert!(conn.feed(&wire, 0).is_err());
    assert_eq!(
        take_output(&mut conn),
        vec![Out::GoAway {
            last_stream_id: 1,
            code: PROTOCOL_ERROR
        }]
    );
}

#[test]
fn last_words_name_the_last_stream_at_once_and_only_once() {
    for graceful_before in [false, true] {
        let (mut conn, mut client) = server();
        open_request(&mut conn, &mut client, 1);
        if graceful_before {
            conn.go_away(ErrorCode::NO_ERROR);
        }
        take_output(&mut conn);
        conn.last_words();
        assert_eq!(
            take_output(&mut conn),
            vec![Out::GoAway {
                last_stream_id: 1,
                code: NO_ERROR
            }]
        );
        conn.last_words();
        assert_eq!(take_output(&mut conn), vec![]);
        // What comes too late was not handled, as promised.
        feed_all(&mut conn, &client.headers(3, GET, true)).unwrap();
        assert_eq!(rst_code(&take_output(&mut conn), 3), Some(REFUSED_STREAM));
    }
    let (mut conn, _) = server();
    conn.go_away(ErrorCode::PROTOCOL_ERROR);
    take_output(&mut conn);
    conn.last_words();
    assert_eq!(take_output(&mut conn), vec![], "an error has said it");
}
