#![no_main]

//! The HAProxy-side session fed with arbitrary bytes, in arbitrary chunk sizes. The first
//! input byte selects whether a valid handshake and one NOTIFY go first, so the fuzzer also
//! reaches the states after the handshake. Nothing may panic.

use libfuzzer_sys::fuzz_target;
use uniproxy_spoe::{AgentHello, ClientConfig, ClientSession, Message, Version, agent_hello_frame};

fuzz_target!(|data: &[u8]| {
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    let mut session = ClientSession::new(ClientConfig::default()).expect("default config is valid");
    let _ = session.take_outbound();

    if mode & 1 == 1 {
        let hello = agent_hello_frame(&AgentHello {
            version: Version::new(2, 0),
            max_frame_size: 16384,
            capabilities: vec!["pipelining".to_string()],
        })
        .expect("AGENT-HELLO encodes");
        let _ = session.feed(&hello);
        let _ = session.notify(1, 1, &[Message { name: "fuzz".to_string(), args: Vec::new() }]);
    }

    let chunk = usize::from(mode >> 1).max(1);
    for piece in body.chunks(chunk) {
        let _ = session.feed(piece);
        let _ = session.take_outbound();
    }
    let _ = session.on_eof();
});
