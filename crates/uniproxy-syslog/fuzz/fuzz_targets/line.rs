#![no_main]

//! Received messages and our own records, rendered into the rings of each format. A rendered line
//! has no control byte but a tab, whatever came in, and is no longer than the directive allows.

use libfuzzer_sys::fuzz_target;
use uniproxy_syslog::{Ident, Level, LogDirective, LogRecord, LogTargets, Received, ReadItem, RingSet, RingSpec, Timestamp};

const FORMATS: [&str; 6] = ["local", "rfc3164", "rfc5424", "priority", "short", "timed"];
const LEN: usize = 200;

fn check_line(line: &[u8], what: &str) {
    assert!(line.len() < LEN, "{what}: {} bytes in a line of at most {}", line.len(), LEN - 1);
    assert!(
        line.iter().all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f)),
        "{what}: a control byte in {:?}",
        String::from_utf8_lossy(line)
    );
}

fuzz_target!(|data: &[u8]| {
    let split = data.iter().position(|&b| b == b'\n').unwrap_or(data.len());
    let (message, host) = (&data[..split], data.get(split + 1..).unwrap_or(&[]));

    // Parsing a received message: no panic, and the text is a part of it.
    let got = Received::parse(message);
    assert!(got.text.len() <= message.len(), "the text is longer than the message");

    let ident = Ident { tag: "uniproxy".into(), hostname: Some("node.example".into()), pid: 42, tz_offset_secs: 0 };
    let rings = RingSet::new();
    let mut targets = LogTargets::new(ident);
    for (i, format) in FORMATS.iter().enumerate() {
        rings
            .create_with(&format!("r{i}"), RingSpec { capacity: 1 << 16, maxlen: None, format: None })
            .expect("a new ring");
        let line = format!("ring@r{i} len {LEN} format {format} local0 debug");
        targets
            .add(LogDirective::parse(&line).expect("the directive is valid"), &rings)
            .expect("the ring exists");
    }
    let now = Timestamp::new(1_700_000_000, 0);
    targets.relay(&got, host, now);
    let rec = LogRecord {
        level: Level::from_number(data.first().copied().unwrap_or(0) % 8).expect("a level"),
        timestamp: now,
        tag: None,
        message,
        sd: &[],
    };
    targets.send(&rec);
    targets.finish();

    for i in 0..FORMATS.len() {
        let ring = rings.get(&format!("r{i}")).expect("the ring");
        let mut reader = ring.reader();
        while let Some(item) = reader.next_item() {
            if let ReadItem::Message(line) = item {
                check_line(&line, FORMATS[i]);
            }
        }
    }
});
