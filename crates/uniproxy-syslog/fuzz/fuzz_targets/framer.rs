#![no_main]

//! The framer cuts a stream into messages. The same stream gives the same messages however it is
//! divided into reads, no message is longer than the limit, and a bad length ends the stream.

use libfuzzer_sys::fuzz_target;
use uniproxy_syslog::{Framer, MAX_MESSAGE};

/// What a run gives: each message, and `None` for the error that ends the stream.
type Events = Vec<Option<Vec<u8>>>;

fn run(lines_only: bool, reads: &[&[u8]]) -> Events {
    let mut events = Vec::new();
    let mut framer = Framer::new(lines_only);
    for read in reads {
        if framer.push(read, |m| events.push(Some(m.to_vec()))).is_err() {
            events.push(None);
            return events;
        }
    }
    framer.finish(|m| events.push(Some(m.to_vec())));
    events
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, stream)) = data.split_first() else { return };
    let lines_only = flags & 1 != 0;

    // The stream in one read, and the same stream cut into reads of sizes taken from the input.
    let whole = run(lines_only, &[stream]);

    let mut reads: Vec<&[u8]> = Vec::new();
    let mut rest = stream;
    let mut sizes = data.iter().skip(1).map(|&b| usize::from(b % 40) + 1).cycle();
    while !rest.is_empty() {
        let n = sizes.next().unwrap_or(1).min(rest.len());
        let (read, tail) = rest.split_at(n);
        reads.push(read);
        rest = tail;
    }
    let cut = run(lines_only, &reads);
    assert_eq!(whole, cut, "the division into reads changes the messages");

    // The byte-at-a-time division is the hardest one.
    let bytes: Vec<&[u8]> = stream.chunks(1).collect();
    assert_eq!(whole, run(lines_only, &bytes), "a read of one byte changes the messages");

    for event in whole.iter().flatten() {
        assert!(event.len() <= MAX_MESSAGE, "a message of {} bytes is longer than the limit", event.len());
        assert!(!lines_only || !event.contains(&b'\n'), "a line message holds an LF");
    }
});
