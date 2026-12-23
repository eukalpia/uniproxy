//! Byte-exact frames for the documented examples. The hex sequences live in `common` and are
//! annotated there field by field, following SPOE.txt 3.2.

use crate::common;

use common::{ACK_EXAMPLE, HAPROXY_HELLO_EXAMPLE, NOTIFY_EXAMPLE};
use std::net::Ipv4Addr;
use uniproxy_spoe::{
    Action, AgentHello, Arg, Data, Disconnect, Frame, FrameDecoder, FrameType, HaproxyHello,
    Message, Scope, StatusCode, Version, ack_frame, agent_hello_frame, decode_ack,
    decode_agent_hello, decode_haproxy_hello, decode_notify, disconnect_frame, haproxy_hello_frame,
    notify_frame,
};

fn example_hello() -> HaproxyHello {
    HaproxyHello {
        supported_versions: "2.0".to_string(),
        max_frame_size: 16384,
        capabilities: vec!["pipelining".to_string()],
        healthcheck: false,
        engine_id: None,
    }
}

fn example_notify() -> Vec<Message> {
    vec![Message {
        name: "get-ip-reputation".to_string(),
        args: vec![Arg {
            name: "ip".to_string(),
            value: Data::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        }],
    }]
}

#[test]
fn haproxy_hello_matches_the_documented_bytes() {
    assert_eq!(
        haproxy_hello_frame(&example_hello()).unwrap(),
        HAPROXY_HELLO_EXAMPLE
    );
}

#[test]
fn haproxy_hello_decodes_back_from_the_documented_bytes() {
    let mut dec = FrameDecoder::new(16384);
    dec.push(HAPROXY_HELLO_EXAMPLE);
    let frame = dec.next_frame().unwrap().expect("one complete frame");
    assert_eq!(frame.frame_type, 1);
    assert_eq!(frame.kind(), Some(FrameType::HaproxyHello));
    assert_eq!(frame.flags, 1);
    assert_eq!((frame.stream_id, frame.frame_id), (0, 0));
    assert_eq!(
        decode_haproxy_hello(&frame.payload).unwrap(),
        example_hello()
    );
    assert_eq!(dec.next_frame(), Ok(None));
}

#[test]
fn notify_matches_the_documented_bytes() {
    assert_eq!(
        notify_frame(1, 1, &example_notify()).unwrap(),
        NOTIFY_EXAMPLE
    );
}

#[test]
fn notify_decodes_back_from_the_documented_bytes() {
    let mut dec = FrameDecoder::new(16384);
    dec.push(NOTIFY_EXAMPLE);
    let frame = dec.next_frame().unwrap().unwrap();
    assert_eq!(frame.kind(), Some(FrameType::Notify));
    assert_eq!((frame.stream_id, frame.frame_id), (1, 1));
    assert_eq!(decode_notify(&frame.payload).unwrap(), example_notify());
}

#[test]
fn ack_matches_the_documented_bytes() {
    let actions = [Action::SetVar {
        scope: Scope::Txn,
        name: "score".to_string(),
        value: Data::Uint32(42),
    }];
    assert_eq!(ack_frame(1, 1, &actions).unwrap(), ACK_EXAMPLE);
}

#[test]
fn ack_decodes_back_from_the_documented_bytes() {
    let mut dec = FrameDecoder::new(16384);
    dec.push(ACK_EXAMPLE);
    let frame = dec.next_frame().unwrap().unwrap();
    assert_eq!(frame.kind(), Some(FrameType::Ack));
    let batch = decode_ack(&frame.payload).unwrap();
    assert_eq!(batch.invalid_names, 0);
    assert_eq!(batch.unknown, 0);
    assert_eq!(
        batch.actions,
        vec![Action::SetVar {
            scope: Scope::Txn,
            name: "score".to_string(),
            value: Data::Uint32(42),
        }]
    );
}

#[test]
fn agent_hello_matches_the_documented_bytes() {
    // version 2.0, max-frame-size 16384, capabilities "pipelining".
    let hello = AgentHello {
        version: Version::new(2, 0),
        max_frame_size: 16384,
        capabilities: vec!["pipelining".to_string()],
    };
    let expected: &[u8] = &[
        // length 64 (0x40)
        0x00, 0x00, 0x00, 0x40, // type 101 (AGENT-HELLO), flags FIN, stream 0, frame 0
        0x65, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // "version" (7), STRING "2.0"
        0x07, b'v', b'e', b'r', b's', b'i', b'o', b'n', 0x08, 0x03, b'2', b'.', b'0',
        // "max-frame-size" (14), UINT32 16384
        0x0E, b'm', b'a', b'x', b'-', b'f', b'r', b'a', b'm', b'e', b'-', b's', b'i', b'z', b'e',
        0x03, 0xF0, 0xF1, 0x06, // "capabilities" (12), STRING "pipelining" (10)
        0x0C, b'c', b'a', b'p', b'a', b'b', b'i', b'l', b'i', b't', b'i', b'e', b's', 0x08, 0x0A,
        b'p', b'i', b'p', b'e', b'l', b'i', b'n', b'i', b'n', b'g',
    ];
    assert_eq!(agent_hello_frame(&hello).unwrap(), expected);
    // And it is accepted by the HAProxy side.
    let mut dec = FrameDecoder::new(16384);
    dec.push(expected);
    let frame = dec.next_frame().unwrap().unwrap();
    assert_eq!(decode_agent_hello(&frame.payload, 16384).unwrap(), hello);
}

#[test]
fn haproxy_disconnect_matches_the_documented_bytes() {
    // status-code 8 (unsupported version), message "bad version".
    let expected: &[u8] = &[
        // length 42 (0x2A)
        0x00, 0x00, 0x00, 0x2A,
        // type 2 (HAPROXY-DISCONNECT), flags FIN, stream 0, frame 0
        0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // "status-code" (11), UINT32 8
        0x0B, b's', b't', b'a', b't', b'u', b's', b'-', b'c', b'o', b'd', b'e', 0x03, 0x08,
        // "message" (7), STRING "bad version" (11)
        0x07, b'm', b'e', b's', b's', b'a', b'g', b'e', 0x08, 0x0B, b'b', b'a', b'd', b' ', b'v',
        b'e', b'r', b's', b'i', b'o', b'n',
    ];
    let got = disconnect_frame(FrameType::HaproxyDisconnect, StatusCode(8), "bad version").unwrap();
    assert_eq!(got, expected);
    let mut dec = FrameDecoder::new(16384);
    dec.push(expected);
    let frame: Frame = dec.next_frame().unwrap().unwrap();
    assert_eq!(
        uniproxy_spoe::decode_disconnect(&frame.payload).unwrap(),
        Disconnect {
            status: StatusCode(8),
            message: "bad version".to_string()
        }
    );
}

#[test]
fn agent_disconnect_uses_the_agent_frame_type() {
    let bytes = disconnect_frame(FrameType::AgentDisconnect, StatusCode(3), "too big").unwrap();
    assert_eq!(bytes[4], 102, "AGENT-DISCONNECT type id");
}
