//! HAProxy-side session: connect, HELLO, version negotiation, pipelining and correlation.

use crate::common;

use common::{
    ACK_EXAMPLE, FIN, HAPROXY_HELLO_EXAMPLE, NOTIFY_EXAMPLE, VARINT_16384, agent_disconnect_frame,
    agent_hello_frame, frame,
};
use std::net::Ipv4Addr;
use uniproxy_spoe::{
    Action, Arg, ClientConfig, ClientSession, Data, Event, FrameDecoder, FrameType, Message, Scope,
    SessionError, State, StatusCode, Version, decode_disconnect,
};

fn msg(name: &str) -> Vec<Message> {
    vec![Message {
        name: name.to_string(),
        args: vec![Arg {
            name: "ip".to_string(),
            value: Data::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        }],
    }]
}

/// Session after the HELLO has been taken from the outbound queue.
fn connected(cfg: ClientConfig) -> ClientSession {
    let mut s = ClientSession::new(cfg).expect("valid config");
    let _ = s.take_outbound();
    s
}

/// A session whose AGENT-HELLO (2.0, 16384, given capabilities) has been accepted.
fn ready_with_caps(caps: &str) -> ClientSession {
    let mut s = connected(ClientConfig::default());
    let events = s.feed(&agent_hello_frame("2.0", &VARINT_16384, caps));
    assert!(matches!(events.as_slice(), [Event::Ready(_)]), "{events:?}");
    s
}

fn ready() -> ClientSession {
    ready_with_caps("pipelining")
}

/// Decodes a single frame from bytes the session wrote.
fn only_frame(bytes: &[u8]) -> uniproxy_spoe::Frame {
    let mut dec = FrameDecoder::new(16384);
    dec.push(bytes);
    let f = dec.next_frame().unwrap().expect("a complete frame");
    assert_eq!(dec.next_frame(), Ok(None), "exactly one frame");
    f
}

#[test]
fn connect_queues_the_haproxy_hello_first() {
    let mut s = ClientSession::new(ClientConfig::default()).unwrap();
    assert_eq!(s.state(), State::AwaitingAgentHello);
    assert_eq!(s.take_outbound(), HAPROXY_HELLO_EXAMPLE);
    assert_eq!(s.take_outbound(), Vec::<u8>::new(), "the queue is drained");
}

#[test]
fn hello_carries_healthcheck_and_engine_id_when_configured() {
    let cfg = ClientConfig {
        healthcheck: true,
        engine_id: Some("eng-1".to_string()),
        ..ClientConfig::default()
    };
    let mut s = ClientSession::new(cfg).unwrap();
    let f = only_frame(&s.take_outbound());
    assert_eq!(f.kind(), Some(FrameType::HaproxyHello));
    let payload = &f.payload;
    // Optional items follow the mandatory three, in HAProxy's order: engine-id, then
    // healthcheck (SPOE.txt 3.2.4; mux_spop.c spop_conn_send_hello).
    let mut expect_tail = Vec::new();
    expect_tail.extend(common::string("engine-id"));
    expect_tail.push(0x08);
    expect_tail.extend(common::string("eng-1"));
    expect_tail.extend(common::string("healthcheck"));
    expect_tail.push(0x11);
    assert!(
        payload.ends_with(&expect_tail),
        "tail {:02x?}",
        &payload[payload.len().saturating_sub(40)..]
    );
}

#[test]
fn agent_hello_completes_the_handshake() {
    let mut s = connected(ClientConfig::default());
    let events = s.feed(&agent_hello_frame("2.0", &VARINT_16384, "pipelining"));
    match events.as_slice() {
        [Event::Ready(info)] => {
            assert_eq!(info.version, Version::new(2, 0));
            assert_eq!(info.max_frame_size, 16384);
            assert!(info.pipelining);
            assert_eq!(info.capabilities, vec!["pipelining".to_string()]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(s.state(), State::Ready);
    assert_eq!(s.max_frame_size(), 16384);
    assert!(
        s.take_outbound().is_empty(),
        "no reply to a good AGENT-HELLO"
    );
}

#[test]
fn negotiated_max_frame_size_is_the_agents_smaller_value() {
    let mut s = connected(ClientConfig::default());
    let events = s.feed(&agent_hello_frame("2.0", &[0xF0, 0xF1, 0x00], "pipelining")); // 4096
    assert!(matches!(events.as_slice(), [Event::Ready(i)] if i.max_frame_size == 4096));
    assert_eq!(s.max_frame_size(), 4096);
}

#[test]
fn pipelining_needs_both_sides() {
    // Agent without the capability: one outstanding frame at a time.
    let mut s = ready_with_caps("");
    assert!(!s.agent().unwrap().pipelining);
    s.notify(1, 1, &msg("m")).unwrap();
    assert_eq!(
        s.notify(1, 2, &msg("m")),
        Err(SessionError::TooManyOutstanding { limit: 1 })
    );

    // We disable pipelining locally: the agent's advertisement is not enough.
    let cfg = ClientConfig {
        pipelining: false,
        ..ClientConfig::default()
    };
    let mut s = connected(cfg);
    let _ = s.feed(&agent_hello_frame("2.0", &VARINT_16384, "pipelining"));
    assert!(!s.agent().unwrap().pipelining);
    s.notify(1, 1, &msg("m")).unwrap();
    assert!(matches!(
        s.notify(1, 2, &msg("m")),
        Err(SessionError::TooManyOutstanding { limit: 1 })
    ));
}

#[test]
fn notify_frame_is_the_documented_notify() {
    let mut s = ready();
    let bytes = s
        .notify(
            1,
            1,
            &[Message {
                name: "get-ip-reputation".to_string(),
                args: vec![Arg {
                    name: "ip".to_string(),
                    value: Data::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
                }],
            }],
        )
        .unwrap();
    assert_eq!(bytes, NOTIFY_EXAMPLE);
    assert_eq!(s.outstanding(), 1);
}

#[test]
fn ack_resolves_the_matching_frame_and_reports_actions() {
    let mut s = ready();
    s.notify(1, 1, &msg("m")).unwrap();
    let events = s.feed(ACK_EXAMPLE);
    assert_eq!(
        events,
        vec![Event::Ack {
            stream_id: 1,
            frame_id: 1,
            actions: vec![Action::SetVar {
                scope: Scope::Txn,
                name: "score".to_string(),
                value: Data::Uint32(42),
            }],
        }]
    );
    assert_eq!(s.outstanding(), 0);
}

#[test]
fn acks_arriving_out_of_order_are_correlated_by_stream_and_frame_id() {
    let mut s = ready();
    s.notify(1, 1, &msg("a")).unwrap();
    s.notify(1, 2, &msg("b")).unwrap();
    s.notify(2, 1, &msg("c")).unwrap();
    assert_eq!(s.outstanding(), 3);

    let mut wire = Vec::new();
    wire.extend(ack_for(2, 1, "from_2_1"));
    wire.extend(ack_for(1, 1, "from_1_1"));
    wire.extend(ack_for(1, 2, "from_1_2"));
    let events = s.feed(&wire);

    let order: Vec<(u64, u64, String)> = events
        .iter()
        .map(|e| match e {
            Event::Ack {
                stream_id,
                frame_id,
                actions,
            } => {
                let Action::SetVar { name, .. } = &actions[0] else {
                    panic!()
                };
                (*stream_id, *frame_id, name.clone())
            }
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(
        order,
        vec![
            (2, 1, "from_2_1".to_string()),
            (1, 1, "from_1_1".to_string()),
            (1, 2, "from_1_2".to_string()),
        ]
    );
    assert_eq!(s.outstanding(), 0);
}

/// ACK for (sid, fid) with one SET-VAR action whose name is `name`.
fn ack_for(sid: u8, fid: u8, name: &str) -> Vec<u8> {
    let mut p = vec![0x01, 0x03, 0x02];
    p.extend(common::string(name));
    p.extend([0x03, 0x01]);
    frame(103, FIN, sid, fid, &p)
}

#[test]
fn ack_for_a_frame_id_never_sent_on_a_known_stream_is_ignored_and_counted() {
    let mut s = ready();
    s.notify(1, 1, &msg("a")).unwrap();
    let _ = s.feed(&ack_for(1, 1, "x"));
    let events = s.feed(&ack_for(1, 9, "late"));
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(s.stats().stray_acks, 1);
    assert_eq!(s.state(), State::Ready);
}

#[test]
fn ack_for_a_stream_never_allocated_is_frame_id_not_found() {
    let mut s = ready();
    s.notify(1, 1, &msg("a")).unwrap();
    let events = s.feed(&ack_for(5, 1, "x"));
    assert!(
        matches!(events.as_slice(), [Event::Error { status, .. }] if *status == StatusCode::FRAME_ID_NOT_FOUND)
    );
    assert_eq!(s.state(), State::Closing);
    let f = only_frame(&s.take_outbound());
    assert_eq!(f.kind(), Some(FrameType::HaproxyDisconnect));
    assert_eq!(
        decode_disconnect(&f.payload).unwrap().status,
        StatusCode::FRAME_ID_NOT_FOUND
    );
}

#[test]
fn cancelled_frame_whose_ack_arrives_late_is_ignored() {
    let mut s = ready();
    s.notify(1, 1, &msg("a")).unwrap();
    assert!(s.cancel(1, 1));
    assert!(!s.cancel(1, 1), "already cancelled");
    assert_eq!(s.outstanding(), 0);
    assert!(s.feed(&ack_for(1, 1, "late")).is_empty());
    assert_eq!(s.stats().stray_acks, 1);
}

#[test]
fn duplicate_outstanding_frame_id_is_rejected_locally() {
    let mut s = ready();
    s.notify(1, 1, &msg("a")).unwrap();
    assert_eq!(
        s.notify(1, 1, &msg("a")),
        Err(SessionError::DuplicateFrame {
            stream_id: 1,
            frame_id: 1
        })
    );
    assert_eq!(s.outstanding(), 1);
}

#[test]
fn zero_stream_or_frame_id_is_rejected_locally() {
    let mut s = ready();
    assert_eq!(s.notify(0, 1, &msg("a")), Err(SessionError::InvalidFrameId));
    assert_eq!(s.notify(1, 0, &msg("a")), Err(SessionError::InvalidFrameId));
}

#[test]
fn outstanding_limit_is_max_waiting_frames() {
    let cfg = ClientConfig {
        max_outstanding: 2,
        ..ClientConfig::default()
    };
    let mut s = connected(cfg);
    let _ = s.feed(&agent_hello_frame("2.0", &VARINT_16384, "pipelining"));
    s.notify(1, 1, &msg("a")).unwrap();
    s.notify(1, 2, &msg("a")).unwrap();
    assert_eq!(
        s.notify(1, 3, &msg("a")),
        Err(SessionError::TooManyOutstanding { limit: 2 })
    );
}

#[test]
fn notify_before_the_handshake_is_refused() {
    let mut s = connected(ClientConfig::default());
    assert_eq!(
        s.notify(1, 1, &msg("a")),
        Err(SessionError::NotReady(State::AwaitingAgentHello))
    );
}

#[test]
fn agent_disconnect_during_the_handshake_is_reported() {
    // SPOE.txt 3.2.3: the agent may answer HELLO with a DISCONNECT and close.
    let mut s = connected(ClientConfig::default());
    let events = s.feed(&agent_disconnect_frame(9, "nope"));
    assert_eq!(
        events,
        vec![Event::Disconnect {
            status: StatusCode(9),
            message: "nope".to_string()
        }]
    );
    assert_eq!(s.state(), State::Closed);
}

#[test]
fn agent_disconnect_after_ready_is_reported_and_closes() {
    let mut s = ready();
    let events = s.feed(&agent_disconnect_frame(0, "bye"));
    assert_eq!(
        events,
        vec![Event::Disconnect {
            status: StatusCode::NORMAL,
            message: "bye".to_string()
        }]
    );
    assert_eq!(s.state(), State::Closed);
    assert!(
        s.feed(ACK_EXAMPLE).is_empty(),
        "closed sessions ignore input"
    );
}

#[test]
fn caller_side_disconnect_sends_haproxy_disconnect_and_waits() {
    let mut s = ready();
    let bytes = s.disconnect(StatusCode::NORMAL, "done");
    let f = only_frame(&bytes);
    assert_eq!(f.kind(), Some(FrameType::HaproxyDisconnect));
    assert_eq!(s.state(), State::Closing);
}

#[test]
fn eof_before_the_agent_closes_is_an_io_error() {
    let mut s = ready();
    assert_eq!(
        s.on_eof(),
        Some(Event::Error {
            status: StatusCode::IO,
            reason: "connection closed before AGENT-DISCONNECT"
        })
    );
    let mut closed = ready();
    let _ = closed.feed(&agent_disconnect_frame(0, ""));
    assert_eq!(closed.on_eof(), None);
}

#[test]
fn timeouts_are_plain_values_for_the_caller() {
    use std::time::Duration;
    let cfg = ClientConfig {
        timeouts: uniproxy_spoe::Timeouts {
            hello: Some(Duration::from_millis(100)),
            idle: None,
            processing: Some(Duration::from_millis(10)),
        },
        ..ClientConfig::default()
    };
    let s = ClientSession::new(cfg).unwrap();
    assert_eq!(s.timeouts().processing, Some(Duration::from_millis(10)));
    assert_eq!(s.timeouts().hello, Some(Duration::from_millis(100)));
    assert_eq!(s.timeouts().idle, None);
}

#[test]
fn config_limits_are_validated() {
    let too_small = ClientConfig {
        max_frame_size: 255,
        ..ClientConfig::default()
    };
    assert!(matches!(
        ClientSession::new(too_small),
        Err(SessionError::InvalidConfig(_))
    ));
    let zero = ClientConfig {
        max_outstanding: 0,
        ..ClientConfig::default()
    };
    assert!(matches!(
        ClientSession::new(zero),
        Err(SessionError::InvalidConfig(_))
    ));
    let ok = ClientConfig {
        max_frame_size: 256,
        ..ClientConfig::default()
    };
    assert!(ClientSession::new(ok).is_ok());
}

#[test]
fn failed_handshake_queues_a_disconnect_with_the_matching_status() {
    // SPOE.txt 3.2.3, "Error encountered by HAProxy during the HELLO handshake": HAProxy
    // replies with HAPROXY-DISCONNECT carrying the status code, then waits for the agent.
    let cases: [(&str, Vec<u8>, u32); 3] = [
        ("3.0", VARINT_16384.to_vec(), 8),
        ("2.0", vec![0xF0, 0xD3, 0x08], 9), // 20000 > our 16384
        ("2.0", vec![0xFF, 0x00], 9),       // 255 < 256
    ];
    for (version, max, status) in cases {
        let mut s = connected(ClientConfig::default());
        let hello = common::frame(
            101,
            FIN,
            0,
            0,
            &common::agent_hello_payload(version, &max, "pipelining"),
        );
        let events = s.feed(&hello);
        assert!(
            matches!(events.as_slice(), [Event::Error { status: st, .. }] if st.0 == status),
            "{version}: {events:?}"
        );
        assert_eq!(s.state(), State::Closing);
        let f = only_frame(&s.take_outbound());
        assert_eq!(f.kind(), Some(FrameType::HaproxyDisconnect));
        assert_eq!(
            decode_disconnect(&f.payload).unwrap().status,
            StatusCode(status)
        );
        // The agent then closes with its own DISCONNECT, and the session is done.
        let bye = s.feed(&agent_disconnect_frame(status as u8, "refused"));
        assert!(matches!(bye.as_slice(), [Event::Disconnect { .. }]));
        assert_eq!(s.state(), State::Closed);
    }
}
