//! What is read from a received message, and how it is passed on: with the header it came with, in
//! the format of the target.

use proptest::prelude::*;
use uniproxy_syslog::{Facility, HostPolicy, Ident, Level, LogTargets, ReadItem, Received, ReceivedTime, RingSet, Timestamp};

/// 2024-03-10T11:12:13.000014Z
fn now() -> Timestamp {
    Timestamp::new(1_710_069_133, 14)
}

/// The line that a target of `ring@r <spec>` gets for `message`, sent by 10.0.0.9.
fn relayed(spec: &str, policy: HostPolicy, message: &str) -> String {
    let rings = RingSet::new();
    let ring = rings.create("r", 1 << 16).unwrap();
    let mut targets = LogTargets::new(Ident { tag: "proxy".into(), hostname: Some("edge".into()), pid: 1, tz_offset_secs: 0 });
    targets.add_line(&format!("ring@r {spec}"), &rings).unwrap();
    let got = Received::parse(message.as_bytes());
    assert_eq!(targets.relay(&got, &policy.apply(got.host, "10.0.0.9"), now()), 1);
    match ring.reader().next_item() {
        Some(ReadItem::Message(line)) => String::from_utf8(line.to_vec()).unwrap(),
        other => panic!("{other:?}"),
    }
}

/// The same with the names as they came.
fn kept(spec: &str, message: &str) -> String {
    relayed(spec, HostPolicy::Keep, message)
}

const NEW: &str = "<165>1 2003-10-11T22:14:15.003Z web1 app 77 ID47 [a@1 k=\"v \\] w\"][b@1] it broke";
const OLD: &str = "<34>Oct  1 22:14:15 web1 su[230]: it broke";

#[test]
fn every_field_of_an_rfc5424_message_is_read() {
    let m = Received::parse(NEW.as_bytes());
    assert_eq!(m.priority, Some((Facility::new(20).unwrap(), Level::Notice)));
    assert_eq!(m.time, ReceivedTime::Iso(b"2003-10-11T22:14:15.003Z"));
    assert_eq!((m.host, m.tag, m.pid, m.msgid), (&b"web1"[..], &b"app"[..], &b"77"[..], &b"ID47"[..]));
    assert_eq!((m.sd, m.text), (&b"[a@1 k=\"v \\] w\"][b@1]"[..], &b"it broke"[..]));
}

#[test]
fn every_field_of_an_rfc3164_message_is_read() {
    let m = Received::parse(OLD.as_bytes());
    assert_eq!(m.priority, Some((Facility::new(4).unwrap(), Level::Crit)));
    assert_eq!(m.time, ReceivedTime::Legacy(b"Oct  1 22:14:15"));
    assert_eq!((m.host, m.tag, m.pid, m.text), (&b"web1"[..], &b"su"[..], &b"230"[..], &b"it broke"[..]));
    let m = Received::parse(b"<34>Oct 11 22:14:15 web1 cron: x: y");
    assert_eq!((m.tag, m.pid, m.text), (&b"cron"[..], &b""[..], &b"x: y"[..]));
    // Without a tag all that follows the name is the text.
    let m = Received::parse(b"<34>Oct 11 22:14:15 web1 it broke");
    assert_eq!((m.host, m.tag, m.text), (&b"web1"[..], &b""[..], &b"it broke"[..]));
}

#[test]
fn a_header_that_cannot_be_read_is_a_part_of_the_text() {
    for text in [
        "1 2003-10-11 web1 app 77 - - x",
        "1 2003-10-11T22:14:15 web1 app 77 - - x",
        "1 2003-10-11T22:14:15.Z web1 app 77 - - x",
        "1 - web1 app 77 - [open x",
        "1 - web1  77 - - x",
        "1 - web1",
        "Okt  1 22:14:15 web1 x",
        "Oct  1 2:14:15 web1 x: y",
        "Oct  1 22:14:15",
        "hello",
        "",
    ] {
        let message = format!("<13>{text}");
        let m = Received::parse(message.as_bytes());
        assert_eq!(m, Received { priority: m.priority, text: text.as_bytes(), ..Received::default() });
        assert!(m.priority.is_some());
    }
}

#[test]
fn what_is_no_priority_is_text_and_the_message_a_notice() {
    for text in ["hello", "<>x", "<192>x", "<1000>x", "<1x>y", "<13", "< 13>x"] {
        let m = Received::parse(text.as_bytes());
        assert_eq!((m, m.level()), (Received::unread(text.as_bytes()), Level::Notice), "{text}");
    }
}

#[test]
fn a_target_without_a_format_gets_the_message_as_it_came() {
    for message in [NEW, OLD, "<13>1 - - - - - - only text", "<13>Oct 11 22:14:15 web1 no tag"] {
        // A name is needed to tell that there was a header.
        let want = message.replace("1 - - - - - - only", "only");
        assert_eq!(kept("local0", message), want);
    }
    assert_eq!(kept("local0", "<13>hello"), "<13>hello");
    assert_eq!(kept("local0", "hello"), "hello");
}

#[test]
fn the_header_is_kept_in_the_format_of_the_target() {
    assert_eq!(kept("format rfc3164 local0", NEW), "<165>Oct 11 22:14:15 web1 app[77]: it broke");
    assert_eq!(kept("format local local0", NEW), "<165>Oct 11 22:14:15 app[77]: it broke");
    assert_eq!(kept("format priority local0", NEW), "<165>it broke");
    assert_eq!(kept("format short local0", NEW), "<5>it broke");
    assert_eq!(kept("format timed local0", NEW), "<5>2003-10-11T22:14:15.003Z it broke");
    assert_eq!(kept("format iso local0", NEW), "2003-10-11T22:14:15.003Z it broke");
    assert_eq!(kept("format raw local0", NEW), "it broke");
    // October has not come yet in March of 2024.
    assert_eq!(kept("format rfc5424 local0", OLD), "<34>1 2023-10-01T22:14:15-00:00 web1 su 230 - - it broke");
    assert_eq!(kept("format rfc5424 local0", "<34>Mar 10 01:02:03 web1 x"), "<34>1 2024-03-10T01:02:03-00:00 web1 - - - - x");
}

#[test]
fn what_a_message_does_not_say_is_filled_in() {
    // The facility of the target, and the time of the arrival.
    assert_eq!(kept("format rfc5424 local7", "hello"), "<189>1 2024-03-10T11:12:13.000014+00:00 - - - - - hello");
    assert_eq!(kept("format rfc3164 local7", "<11>hello"), "<11>Mar 10 11:12:13 localhost hello");
    // A sender that does not know the time is taken at its word where that can be said.
    let unknown = "<13>1 - web1 - - - - hello";
    assert_eq!(kept("format rfc5424 local0", unknown), unknown);
    assert_eq!(kept("format rfc3164 local0", unknown), "<13>Mar 10 11:12:13 web1 hello");
}

#[test]
fn the_name_of_the_sender_is_kept_filled_in_replaced_or_joined() {
    let nameless = "<13>1 - - app - - - hello";
    for (policy, named, unnamed) in [
        (HostPolicy::Keep, "web1", "-"),
        (HostPolicy::Fill, "web1", "10.0.0.9"),
        (HostPolicy::Replace, "10.0.0.9", "10.0.0.9"),
        (HostPolicy::Append, "web1,10.0.0.9", "10.0.0.9"),
    ] {
        assert_eq!(relayed("format rfc5424 local0", policy, NEW), NEW.replace("web1", named), "{policy:?}");
        assert_eq!(relayed("format rfc5424 local0", policy, nameless), nameless.replace("1 - -", &format!("1 - {unnamed}")), "{policy:?}");
    }
    assert_eq!(&*HostPolicy::Replace.apply(b"web1", ""), b"web1", "a sender without an address");
}

#[test]
fn the_level_of_the_message_is_what_a_target_goes_by() {
    let rings = RingSet::new();
    let ring = rings.create("r", 4096).unwrap();
    let mut targets = LogTargets::new(Ident::default());
    targets.add_line("ring@r local0 err", &rings).unwrap();
    assert_eq!(targets.relay(&Received::parse(b"<13>notice"), b"", now()), 0);
    assert_eq!(targets.relay(&Received::parse(b"<11>error"), b"", now()), 1);
    assert_eq!(targets.relay(&Received::parse(b"<11>\n"), b"", now()), 0, "there is nothing to tell");
    assert_eq!(ring.stats().written, 1);
    // One that does not tell its level is not held back.
    assert_eq!(targets.relay(&Received::parse(b"no priority"), b"", now()), 1);
}

proptest! {
    /// Any bytes can be read and written in every format.
    #[test]
    fn any_message_is_passed_on(head in "(<[0-9]{0,4}>)?(1 |[JO][a-z]{2} )?[-0-9T:.Z ]{0,40}", rest in prop::collection::vec(any::<u8>(), 0..80), format in 0usize..8) {
        let message = [head.as_bytes(), &rest].concat();
        let rings = RingSet::new();
        rings.create("r", 1 << 16).unwrap();
        let mut targets = LogTargets::new(Ident::default());
        let format = ["local", "rfc3164", "rfc5424", "priority", "short", "timed", "iso", "raw"][format];
        targets.add_line(&format!("ring@r format {format} local0"), &rings).unwrap();
        targets.add_line("ring@r local0", &rings).unwrap();
        let got = Received::parse(&message);
        targets.relay(&got, got.host, now());
        prop_assert!(message.ends_with(got.text));
    }
}

#[test]
fn control_bytes_of_a_received_message_never_start_a_line() {
    // Every field and the text can carry any byte that the sender chose. None may end the line.
    let forged = "<165>1 2003-10-11T22:14:15.003Z web\n1 app\r 77 ID47 [a@1 k=\"x\ny\0\x7f\"] it\nbroke\0\n";
    let line = kept("format rfc5424 local0 info", forged);
    assert!(!line.bytes().any(|b| b < 0x20 || b == 0x7f), "{line:?}");
    assert!(line.contains("web#0A1") && line.contains("it#0Abroke"), "{line:?}");
    let old = "<34>Oct  1 22:14:15 we\nb1 su\r[230]: it\nbroke";
    let line = kept("format rfc3164 local0 info", old);
    assert!(!line.bytes().any(|b| b < 0x20 || b == 0x7f), "{line:?}");
    assert!(line.ends_with("su#0D[230]: it#0Abroke"), "{line:?}");
}

/// The text of a message of RFC 5424 is optional: its structured data may be all that it says.
#[test]
fn structured_data_without_a_text_is_passed_on() {
    for message in ["<165>1 2003-10-11T22:14:15.003Z web1 app 77 ID47 [a@1 k=\"v\"]", "<165>1 2003-10-11T22:14:15.003Z web1 app 77 ID47 [a@1 k=\"v\"] "] {
        for spec in ["local0", "format rfc5424 local0"] {
            assert_eq!(kept(spec, message).trim_end(), message.trim_end(), "{spec}");
        }
    }
    // Where there is no place for the data, nothing is left to tell.
    let rings = RingSet::new();
    rings.create("r", 1 << 16).unwrap();
    let mut targets = LogTargets::new(Ident::default());
    targets.add_line("ring@r format rfc3164 local0", &rings).unwrap();
    targets.add_line("ring@r format rfc5424 local0", &rings).unwrap();
    let got = |text: &'static str| Received::parse(text.as_bytes());
    assert_eq!(targets.relay(&got("<165>1 2003-10-11T22:14:15.003Z web1 app 77 ID47 [a@1]"), b"web1", now()), 1);
    assert_eq!(targets.relay(&got("<165>1 2003-10-11T22:14:15.003Z web1 app 77 ID47 -"), b"web1", now()), 0);
}

/// The fields of the header of RFC 5424 are visible ASCII; the values of its data and the text are UTF-8.
#[test]
fn a_field_of_the_header_has_visible_ascii_only() {
    let line = kept("format rfc5424 local0", "<165>1 2003-10-11T22:14:15.003Z w\teb \u{fc}pp 7\u{7f}7 ID\u{e9} [a@1 k=\"\u{fc}\"] \u{fc}ber");
    assert_eq!(line, "<165>1 2003-10-11T22:14:15.003Z w#09eb #C3#BCpp 7#7F7 ID#C3#A9 [a@1 k=\"\u{fc}\"] \u{fc}ber");
}
