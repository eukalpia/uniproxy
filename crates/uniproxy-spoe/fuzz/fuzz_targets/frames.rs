#![no_main]

//! Frame envelope and every payload decoder on raw bytes. Nothing may panic. Values that
//! decode must survive a re-encode: the typed-data and ACK decoders are checked for a
//! round trip, because encode and decode are written against the same spec and a mismatch
//! means one of them is wrong.

use libfuzzer_sys::fuzz_target;
use uniproxy_spoe::{
    FrameDecoder, ack_payload, decode_ack, decode_agent_hello, decode_data, decode_disconnect,
    decode_haproxy_hello, decode_notify, decode_varint,
};

fuzz_target!(|data: &[u8]| {
    let _ = decode_varint(data);

    if let Ok((value, _)) = decode_data(data) {
        let mut out = Vec::new();
        value.encode(&mut out);
        assert_eq!(decode_data(&out).map(|(v, _)| v), Ok(value));
    }

    let mut dec = FrameDecoder::new(16384);
    dec.push(data);
    while let Ok(Some(frame)) = dec.next_frame() {
        let _ = decode_notify(&frame.payload);
        let _ = decode_disconnect(&frame.payload);
        let _ = decode_agent_hello(&frame.payload, 16384);
        let _ = decode_haproxy_hello(&frame.payload);
        if let Ok(batch) = decode_ack(&frame.payload) {
            let encoded = ack_payload(&batch.actions).expect("decoded actions re-encode");
            let again = decode_ack(&encoded).expect("re-encoded actions decode");
            assert_eq!(again.actions, batch.actions);
        }
    }
});
