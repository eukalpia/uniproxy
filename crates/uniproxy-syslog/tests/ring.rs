//! In-memory ring: bounded payload, overwrite of the oldest entries, readers that report loss.

use std::sync::Arc;

use uniproxy_syslog::{
    Ident, LINE_COST, Level, LogDirective, LogRecord, LogTargets, ReadItem, RingSet, Timestamp,
};

fn line(i: usize) -> Vec<u8> {
    let mut v = format!("{i:03}").into_bytes();
    v.resize(100, b'x');
    v
}

#[test]
fn ring_overwrites_oldest_and_reader_reports_loss() {
    let rings = RingSet::new();
    let ring = rings.create("events", 2 * (100 + LINE_COST) + 50).unwrap();
    for i in 0..10 {
        assert!(ring.push(&line(i)));
    }
    // There is room for two lines of 100 bytes.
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
    let ring = rings.create("tiny", LINE_COST + 10).unwrap();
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

#[test]
fn a_ring_cuts_its_lines_to_maxlen() {
    use uniproxy_syslog::RingSpec;
    let rings = RingSet::new();
    let ring = rings
        .create_with("cut", RingSpec { capacity: 1000, maxlen: Some(5), format: None })
        .unwrap();
    assert!(ring.push(b"abcdefgh"));
    match ring.reader().next_item() {
        Some(ReadItem::Message(m)) => assert_eq!(&m[..], b"abcde"),
        other => panic!("expected the cut line, got {other:?}"),
    }
}

#[test]
fn a_ring_format_replaces_the_format_of_the_directive() {
    use uniproxy_syslog::{Format, RingSpec};
    let rings = RingSet::new();
    rings
        .create_with("raw", RingSpec { capacity: 4096, maxlen: None, format: Some(Format::Raw) })
        .unwrap();
    let mut targets = LogTargets::new(Ident {
        tag: "uniproxy".into(),
        hostname: Some("edge1".into()),
        pid: 7,
        tz_offset_secs: 0,
    });
    targets.add_line("ring@raw format rfc5424 local0 info", &rings).unwrap();
    let rec = LogRecord {
        level: Level::Info,
        timestamp: Timestamp::new(1_704_164_645, 123_456),
        tag: None,
        message: b"ready",
        sd: b"",
    };
    assert_eq!(targets.send(&rec), 1);
    match rings.get("raw").unwrap().reader().next_item() {
        Some(ReadItem::Message(m)) => assert_eq!(&m[..], b"ready"),
        other => panic!("expected the raw line, got {other:?}"),
    }
}

#[test]
fn a_reader_waits_for_a_line_and_gives_up_after_the_timeout() {
    use std::time::{Duration, Instant};
    let rings = RingSet::new();
    let ring = rings.create("waited", 1000).unwrap();
    let mut reader = ring.reader_at_end();
    let started = Instant::now();
    assert!(!reader.wait(Duration::from_millis(20)));
    assert!(started.elapsed() >= Duration::from_millis(20));
    let writer = Arc::clone(&ring);
    let handle = std::thread::spawn(move || writer.push(b"late"));
    assert!(reader.wait(Duration::from_secs(10)));
    assert!(handle.join().unwrap());
    assert!(matches!(reader.next_item(), Some(ReadItem::Message(_))));
}

#[test]
fn a_reader_from_the_end_does_not_see_older_lines() {
    let rings = RingSet::new();
    let ring = rings.create("tail", 1000).unwrap();
    ring.push(b"old");
    let mut reader = ring.reader_at_end();
    assert!(reader.next_item().is_none());
    ring.push(b"new");
    match reader.next_item() {
        Some(ReadItem::Message(m)) => assert_eq!(&m[..], b"new"),
        other => panic!("expected the new line, got {other:?}"),
    }
}

#[test]
fn empty_lines_do_not_grow_a_ring_without_end() {
    let rings = RingSet::new();
    let ring = rings.create("flood", 100 * LINE_COST).unwrap();
    for _ in 0..10_000 {
        assert!(ring.push(b""));
    }
    assert_eq!(ring.stats().overwritten, 9_900);
    assert_eq!(ring.newest(usize::MAX, usize::MAX).len(), 100);
}

#[test]
fn the_newest_lines_are_given_oldest_first_within_both_bounds() {
    let rings = RingSet::new();
    let ring = rings.create("dump", 4096).unwrap();
    for line in ["a", "bb", "ccc", "dddd"] {
        ring.push(line.as_bytes());
    }
    let texts = |lines, bytes| ring.newest(lines, bytes).iter().map(|l| String::from_utf8(l.to_vec()).unwrap()).collect::<Vec<_>>();
    assert_eq!(texts(10, 100), ["a", "bb", "ccc", "dddd"]);
    assert_eq!(texts(2, 100), ["ccc", "dddd"]);
    assert_eq!(texts(10, 8), ["ccc", "dddd"]);
    assert!(texts(10, 3).is_empty());
}

#[test]
fn a_batch_has_what_fits_and_tells_what_was_lost() {
    let rings = RingSet::new();
    let ring = rings.create("batch", 3 * (LINE_COST + 1)).unwrap();
    let mut reader = ring.reader();
    for line in [b"1", b"2", b"3", b"4", b"5"] {
        ring.push(line);
    }
    let mut take = |bytes| {
        let (lines, lost) = reader.next_batch(bytes);
        (lines.concat(), lost)
    };
    assert_eq!(take(3), (b"34".to_vec(), 2));
    assert_eq!(take(1000), (b"5".to_vec(), 0));
    assert_eq!(take(1000), (Vec::new(), 0));
}
