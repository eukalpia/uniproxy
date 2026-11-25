//! End-to-end between `ClientSession` (HAProxy side) and a fake agent built from the
//! agent-side codec. Bytes move between them in memory, in small chunks, as a socket would.

mod common;

use uniproxy_spoe::agent::{
    AgentHello, Frame, FrameDecoder, FrameType, StatusCode, ack_frame, agent_disconnect_frame,
    agent_hello_frame, decode_haproxy_hello, decode_notify,
};
use uniproxy_spoe::{
    Action, Arg, ClientConfig, ClientSession, Data, Event, Message, Scope, State, Version,
};

struct FakeAgent {
    dec: FrameDecoder,
    /// Replies held back to be sent in reverse order, to exercise pipelining.
    held: Vec<Vec<u8>>,
    seen_notifies: usize,
}

impl FakeAgent {
    fn new() -> Self {
        Self {
            dec: FrameDecoder::new(16384),
            held: Vec::new(),
            seen_notifies: 0,
        }
    }

    /// Consumes bytes the HAProxy side wrote and returns the bytes the agent answers
    /// immediately (AGENT-HELLO), holding ACKs back.
    fn receive(&mut self, bytes: &[u8]) -> Vec<u8> {
        self.dec.push(bytes);
        let mut out = Vec::new();
        while let Some(frame) = self.dec.next_frame().expect("well-formed HAProxy frames") {
            match frame.kind() {
                Some(FrameType::HaproxyHello) => {
                    let hello = decode_haproxy_hello(&frame.payload).unwrap();
                    assert_eq!(hello.supported_versions, "2.0");
                    assert_eq!(hello.max_frame_size, 16384);
                    assert!(hello.capabilities.iter().any(|c| c == "pipelining"));
                    out.extend(
                        agent_hello_frame(&AgentHello {
                            version: Version::new(2, 0),
                            max_frame_size: 16384,
                            capabilities: vec!["pipelining".to_string()],
                        })
                        .unwrap(),
                    );
                }
                Some(FrameType::Notify) => {
                    self.seen_notifies += 1;
                    let msgs = decode_notify(&frame.payload).unwrap();
                    let ip = match &msgs[0].args[0].value {
                        Data::Ipv4(ip) => *ip,
                        other => panic!("{other:?}"),
                    };
                    // Score = last octet of the client address, as a UINT32 variable.
                    let actions = [Action::SetVar {
                        scope: Scope::Txn,
                        name: "score".to_string(),
                        value: Data::Uint32(u32::from(ip.octets()[3])),
                    }];
                    self.held
                        .push(ack_frame(frame.stream_id, frame.frame_id, &actions).unwrap());
                }
                other => panic!("unexpected frame from HAProxy: {other:?}"),
            }
        }
        out
    }

    /// Releases held ACKs in reverse arrival order.
    fn release_reversed(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(f) = self.held.pop() {
            out.extend(f);
        }
        out
    }
}

fn notify(addr: [u8; 4]) -> Vec<Message> {
    vec![Message {
        name: "get-ip-reputation".to_string(),
        args: vec![Arg {
            name: "ip".to_string(),
            value: Data::Ipv4(std::net::Ipv4Addr::from(addr)),
        }],
    }]
}

/// Runs `wire` through the session one chunk at a time, collecting every event.
fn pump(session: &mut ClientSession, wire: &[u8], chunk: usize) -> Vec<Event> {
    let mut events = Vec::new();
    for piece in wire.chunks(chunk) {
        events.extend(session.feed(piece));
    }
    events
}

#[test]
fn full_session_with_pipelined_notifies_and_reversed_acks() {
    let mut session = ClientSession::new(ClientConfig::default()).unwrap();
    let mut agent = FakeAgent::new();

    // Handshake.
    let hello = session.take_outbound();
    let agent_reply = agent.receive(&hello);
    let events = pump(&mut session, &agent_reply, 3);
    assert!(
        matches!(events.as_slice(), [Event::Ready(info)] if info.version == Version::new(2, 0))
    );
    assert_eq!(session.state(), State::Ready);

    // Five pipelined NOTIFYs on one stream.
    let addrs = [
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        [10, 0, 0, 3],
        [10, 0, 0, 4],
        [10, 0, 0, 5],
    ];
    let mut wire = Vec::new();
    for (i, addr) in addrs.iter().enumerate() {
        wire.extend(session.notify(7, i as u64 + 1, &notify(*addr)).unwrap());
    }
    assert_eq!(session.outstanding(), 5);
    let _ = agent.receive(&wire);
    assert_eq!(agent.seen_notifies, 5);

    // The agent answers in reverse order, in small chunks.
    let acks = agent.release_reversed();
    let events = pump(&mut session, &acks, 7);
    let frame_ids: Vec<u64> = events
        .iter()
        .map(|e| match e {
            Event::Ack {
                stream_id,
                frame_id,
                actions,
            } => {
                assert_eq!(*stream_id, 7);
                let Action::SetVar { value, .. } = &actions[0] else {
                    panic!()
                };
                assert_eq!(
                    *value,
                    Data::Uint32(u32::from(addrs[*frame_id as usize - 1][3]))
                );
                *frame_id
            }
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(frame_ids, vec![5, 4, 3, 2, 1]);
    assert_eq!(session.outstanding(), 0);

    // Clean shutdown: the agent answers our DISCONNECT with its own.
    let bye = session.disconnect(StatusCode::NORMAL, "shutdown");
    let f: Frame = {
        let mut d = FrameDecoder::new(16384);
        d.push(&bye);
        d.next_frame().unwrap().unwrap()
    };
    assert_eq!(f.kind(), Some(FrameType::HaproxyDisconnect));
    let events = pump(
        &mut session,
        &agent_disconnect_frame(StatusCode::NORMAL, "bye").unwrap(),
        2,
    );
    assert_eq!(
        events,
        vec![Event::Disconnect {
            status: StatusCode::NORMAL,
            message: "bye".to_string()
        }]
    );
    assert_eq!(session.state(), State::Closed);
}

#[test]
fn healthcheck_hello_is_visible_to_the_agent() {
    let cfg = ClientConfig {
        healthcheck: true,
        ..ClientConfig::default()
    };
    let mut session = ClientSession::new(cfg).unwrap();
    let hello = session.take_outbound();
    let mut dec = FrameDecoder::new(16384);
    dec.push(&hello);
    let frame = dec.next_frame().unwrap().unwrap();
    let decoded = decode_haproxy_hello(&frame.payload).unwrap();
    assert!(decoded.healthcheck);
    assert_eq!(decoded.engine_id, None);
}

#[test]
fn agent_without_pipelining_serialises_notifies() {
    let mut session = ClientSession::new(ClientConfig::default()).unwrap();
    let _ = session.take_outbound();
    let reply = agent_hello_frame(&AgentHello {
        version: Version::new(2, 0),
        max_frame_size: 16384,
        capabilities: vec![],
    })
    .unwrap();
    let ev = session.feed(&reply);
    assert!(matches!(ev.as_slice(), [Event::Ready(info)] if !info.pipelining));
    session.notify(1, 1, &notify([10, 0, 0, 1])).unwrap();
    assert!(session.notify(1, 2, &notify([10, 0, 0, 2])).is_err());
}
