#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_dns::wire::Message;

fuzz_target!(|data: &[u8]| {
    // Full decode and the question-only path must both return, never panic.
    let full = Message::decode(data);
    let questions = Message::decode_questions(data);
    // A full decode can only succeed when the question-only path does too.
    if full.is_ok() {
        assert!(questions.is_ok());
    }
});
