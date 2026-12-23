//! Property tests: round-trips, and no panic on arbitrary input at any layer.

use crate::common;

use proptest::collection::vec;
use proptest::prelude::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use uniproxy_spoe::{
    Action, Arg, ClientConfig, ClientSession, Data, FrameDecoder, Message, Scope, ack_frame,
    decode_ack, decode_agent_hello, decode_data, decode_disconnect, decode_haproxy_hello,
    decode_notify, decode_varint, encode_varint, notify_frame,
};

fn data() -> impl Strategy<Value = Data> {
    prop_oneof![
        Just(Data::Null),
        any::<bool>().prop_map(Data::Bool),
        any::<i32>().prop_map(Data::Int32),
        any::<u32>().prop_map(Data::Uint32),
        any::<i64>().prop_map(Data::Int64),
        any::<u64>().prop_map(Data::Uint64),
        any::<[u8; 4]>().prop_map(|o| Data::Ipv4(Ipv4Addr::from(o))),
        any::<[u8; 16]>().prop_map(|o| Data::Ipv6(Ipv6Addr::from(o))),
        vec(any::<u8>(), 0..64).prop_map(Data::String),
        vec(any::<u8>(), 0..64).prop_map(Data::Binary),
    ]
}

fn scope() -> impl Strategy<Value = Scope> {
    prop_oneof![
        Just(Scope::Proc),
        Just(Scope::Sess),
        Just(Scope::Txn),
        Just(Scope::Req),
        Just(Scope::Res),
    ]
}

fn valid_name() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_.]{1,20}"
}

fn action() -> impl Strategy<Value = Action> {
    prop_oneof![
        (scope(), valid_name(), data()).prop_map(|(scope, name, value)| Action::SetVar {
            scope,
            name,
            value
        }),
        (scope(), valid_name()).prop_map(|(scope, name)| Action::UnsetVar { scope, name }),
    ]
}

fn message() -> impl Strategy<Value = Message> {
    (
        "[a-z-]{1,16}",
        vec(
            ("[a-z]{0,8}", data()).prop_map(|(name, value)| Arg { name, value }),
            0..6,
        ),
    )
        .prop_map(|(name, args)| Message { name, args })
}

proptest! {
    #[test]
    fn varint_round_trips_any_u64(v in any::<u64>()) {
        let mut out = Vec::new();
        encode_varint(v, &mut out);
        prop_assert!(out.len() <= 10);
        prop_assert_eq!(decode_varint(&out), Ok((v, out.len())));
    }

    #[test]
    fn typed_data_round_trips(d in data()) {
        let mut out = Vec::new();
        d.encode(&mut out);
        prop_assert_eq!(decode_data(&out), Ok((d.clone(), out.len())));
    }

    #[test]
    fn decode_data_never_panics(bytes in vec(any::<u8>(), 0..256)) {
        let _ = decode_data(&bytes);
    }

    #[test]
    fn decode_varint_never_panics(bytes in vec(any::<u8>(), 0..32)) {
        let _ = decode_varint(&bytes);
    }

    #[test]
    fn ack_round_trips_through_a_frame(actions in vec(action(), 0..16)) {
        let bytes = ack_frame(3, 7, &actions).unwrap();
        let mut dec = FrameDecoder::new(16384);
        dec.push(&bytes);
        let frame = dec.next_frame().unwrap().unwrap();
        let batch = decode_ack(&frame.payload).unwrap();
        prop_assert_eq!(batch.invalid_names, 0);
        prop_assert_eq!(batch.unknown, 0);
        prop_assert_eq!(batch.actions, actions);
    }

    #[test]
    fn notify_round_trips_through_a_frame(msgs in vec(message(), 0..8)) {
        let bytes = notify_frame(1, 1, &msgs).unwrap();
        let mut dec = FrameDecoder::new(16384 * 4);
        dec.push(&bytes);
        let frame = dec.next_frame().unwrap().unwrap();
        prop_assert_eq!(decode_notify(&frame.payload).unwrap(), msgs);
    }

    #[test]
    fn payload_decoders_never_panic(bytes in vec(any::<u8>(), 0..512)) {
        let _ = decode_ack(&bytes);
        let _ = decode_notify(&bytes);
        let _ = decode_disconnect(&bytes);
        let _ = decode_agent_hello(&bytes, 16384);
        let _ = decode_haproxy_hello(&bytes);
    }

    #[test]
    fn frame_decoder_never_panics_on_arbitrary_chunks(chunks in vec(vec(any::<u8>(), 0..200), 0..12)) {
        let mut dec = FrameDecoder::new(1024);
        for c in &chunks {
            dec.push(c);
            while let Ok(Some(_)) = dec.next_frame() {}
        }
    }

    #[test]
    fn session_never_panics_on_arbitrary_bytes(chunks in vec(vec(any::<u8>(), 0..300), 0..16)) {
        let mut s = ClientSession::new(ClientConfig::default()).unwrap();
        let _ = s.take_outbound();
        for c in &chunks {
            let _ = s.feed(c);
            let _ = s.take_outbound();
        }
        let _ = s.on_eof();
    }

    #[test]
    fn session_never_panics_on_well_framed_garbage_after_handshake(
        frames in vec((prop_oneof![Just(1u8), Just(2), Just(3), Just(101), Just(102), Just(103), any::<u8>()],
                       0u8..3, 0u8..4, 0u8..4, vec(any::<u8>(), 0..120)), 0..12),
    ) {
        let mut s = ClientSession::new(ClientConfig::default()).unwrap();
        let _ = s.take_outbound();
        let _ = s.feed(&common::agent_hello_frame("2.0", &common::VARINT_16384, "pipelining"));
        let _ = s.notify(1, 1, &[Message { name: "m".into(), args: vec![] }]);
        for (kind, flag, sid, fid, payload) in frames {
            let flags = if flag == 0 { 0 } else { common::FIN };
            let bytes = common::frame(kind, flags, sid, fid, &payload);
            let _ = s.feed(&bytes);
            let _ = s.take_outbound();
        }
    }
}
