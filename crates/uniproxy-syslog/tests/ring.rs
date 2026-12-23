//! In-memory ring: bounded payload, overwrite of the oldest entries, readers that report loss.

use std::sync::Arc;

use uniproxy_syslog::{
    Ident, Level, LogDirective, LogRecord, LogTargets, ReadItem, RingSet, Timestamp,
};

fn line(i: usize) -> Vec<u8> {
    let mut v = format!("{i:03}").into_bytes();
    v.resize(100, b'x');
    v
}

#[test]
fn ring_overwrites_oldest_and_reader_reports_loss() {
    let rings = RingSet::new();
    let ring = rings.create("events", 250).unwrap();
    for i in 0..10 {
        assert!(ring.push(&line(i)));
    }
    // 250 bytes hold two 100-byte entries.
    let stats = ring.stats();
    assert_eq!(stats.written, 10);
    assert_eq!(stats.overwritten, 8);

    let mut reader = ring.reader();
    assert!(matches!(reader.next_item(), Some(ReadItem::Lost(8))));
    match reader.next_item() {
        Some(ReadItem::Message(m)) => assert_eq!(&m[..3], b"008"),
        other => panic!("expected message 8, got {other:?}"),
    }
    match reader.next_item() {
        Some(ReadItem::Message(m)) => assert_eq!(&m[..3], b"009"),
        other => panic!("expected message 9, got {other:?}"),
    }
    assert!(reader.next_item().is_none());
}

#[test]
fn reader_sees_new_messages_after_catching_up() {
    let rings = RingSet::new();
    let ring = rings.create("r", 1024).unwrap();
    let mut reader = ring.reader();
    assert!(reader.next_item().is_none());
    ring.push(b"first");
    match reader.next_item() {
        Some(ReadItem::Message(m)) => assert_eq!(&*m, b"first"),
        other => panic!("expected first, got {other:?}"),
    }
    assert!(reader.next_item().is_none());
}

#[test]
fn oversized_entry_is_dropped_and_counted() {
    let rings = RingSet::new();
    let ring = rings.create("tiny", 10).unwrap();
    assert!(!ring.push(&[b'a'; 20]));
    assert_eq!(ring.stats().dropped, 1);
    assert_eq!(ring.stats().written, 0);
}

#[test]
fn ring_names_must_be_unique_and_nonempty() {
    let rings = RingSet::new();
    rings.create("a", 64).unwrap();
    assert!(rings.create("a", 64).is_err());
    assert!(rings.create("", 64).is_err());
    assert!(rings.create("b c", 64).is_err());
    assert!(rings.create("z", 0).is_err());
    assert_eq!(rings.names(), vec!["a".to_string()]);
    assert!(rings.get("a").is_some());
    assert!(rings.get("missing").is_none());
}

#[test]
fn ring_target_receives_line_without_lf() {
    let rings = RingSet::new();
    let ring: Arc<_> = rings.create("events", 4096).unwrap();
    let mut targets = LogTargets::new(Ident {
        tag: "haproxy".into(),
        hostname: None,
        pid: 1,
        tz_offset_secs: 0,
    });
    targets
        .add(
            LogDirective::parse("ring@events format raw local0 debug").unwrap(),
            &rings,
        )
        .unwrap();
    let rec = LogRecord {
        level: Level::Notice,
        timestamp: Timestamp::new(0, 0),
        tag: None,
        message: b"hello",
        sd: b"",
    };
    assert_eq!(targets.send(&rec), 1);
    match ring.reader().next_item() {
        Some(ReadItem::Message(m)) => assert_eq!(&*m, b"hello"),
        other => panic!("expected hello, got {other:?}"),
    }
}

#[test]
fn ring_target_with_unknown_name_is_rejected() {
    let rings = RingSet::new();
    let mut targets = LogTargets::new(Ident::default());
    let err = targets.add(
        LogDirective::parse("ring@nope format raw local0").unwrap(),
        &rings,
    );
    assert!(err.is_err());
}
