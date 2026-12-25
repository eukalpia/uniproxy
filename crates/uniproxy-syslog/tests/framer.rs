//! Cutting a stream into messages: both ways of RFC 6587, in pieces of any size, and the limits.

use proptest::prelude::*;
use uniproxy_syslog::{BadFrame, Framer, MAX_MESSAGE};

/// The messages that come out of `parts`.
fn cut(framer: &mut Framer, parts: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut got = Vec::new();
    for part in parts {
        framer.push(part, |m| got.push(m.to_vec())).expect("a stream of messages");
    }
    got
}

#[test]
fn lines_are_cut_across_reads_and_lose_their_crlf() {
    assert_eq!(cut(&mut Framer::new(false), &[b"abc\r\nde", b"f\n"]), [&b"abc"[..], b"def"]);
}

#[test]
fn counted_messages_are_read_across_reads() {
    assert_eq!(cut(&mut Framer::new(false), &[b"5 hel", b"lo3 abc", b"1", b"0", b" 0123456789"]), [&b"hello"[..], b"abc", b"0123456789"]);
}

#[test]
fn counted_messages_and_lines_can_follow_each_other() {
    assert_eq!(cut(&mut Framer::new(false), &[b"3 abc", b"line\n", b"2 ok"]), [&b"abc"[..], b"line", b"ok"]);
}

#[test]
fn a_counted_message_may_have_line_breaks() {
    assert_eq!(cut(&mut Framer::new(false), &[b"5 a\nb\nc\n"]), [&b"a\nb\nc"[..]]);
}

#[test]
fn a_line_that_starts_with_digits_is_a_line() {
    assert_eq!(cut(&mut Framer::new(false), &[b"2024-01-01 boot\n"]), [&b"2024-01-01 boot"[..]]);
}

#[test]
fn with_lines_only_a_length_is_a_part_of_the_line() {
    assert_eq!(cut(&mut Framer::new(true), &[b"5 hello\n"]), [&b"5 hello"[..]]);
}

#[test]
fn empty_lines_are_no_messages() {
    assert_eq!(cut(&mut Framer::new(false), &[b"\n\r\nx\n"]), [&b"x"[..]]);
}

#[test]
fn a_line_longer_than_the_limit_is_cut_and_the_rest_of_it_is_not_seen() {
    let long = vec![b'a'; MAX_MESSAGE + 100];
    let whole = [&long[..], b"\nok\n"].concat();
    let mut f = Framer::new(false);
    assert_eq!(cut(&mut f, &[&whole]), [&long[..MAX_MESSAGE], b"ok"]);
    // The same when its end has not come yet.
    assert_eq!(cut(&mut f, &[&long]), [&long[..MAX_MESSAGE]]);
    assert!(cut(&mut f, &[b"still the same line", b" and more\n"]).is_empty());
    assert_eq!(cut(&mut f, &[b"next\n"]), [&b"next"[..]]);
}

#[test]
fn a_length_that_cannot_be_ends_the_connection() {
    for bad in [format!("{} x", MAX_MESSAGE + 1), "0 ".into(), "999999999 x".into()] {
        assert_eq!(Framer::new(false).push(bad.as_bytes(), |_| panic!("a message")), Err(BadFrame), "{bad}");
    }
}

#[test]
fn a_length_with_leading_zeros_is_still_a_length() {
    // Ten digits: the count is read, not taken for a line.
    assert_eq!(cut(&mut Framer::new(false), &[b"0000000005 hello"]), [&b"hello"[..]]);
}

#[test]
fn a_last_line_that_starts_with_digits_is_delivered() {
    let last = |bytes: &[u8]| {
        let (mut f, mut got) = (Framer::new(false), Vec::new());
        f.push(bytes, |_| ()).unwrap();
        f.finish(|m| got = m.to_vec());
        got
    };
    assert_eq!(last(b"2024-01-01 boot"), b"2024-01-01 boot");
    assert_eq!(last(b"1234"), b"1234");
}

#[test]
fn the_last_line_needs_no_line_break_and_a_cut_message_is_none() {
    let last = |bytes: &[u8]| {
        let (mut f, mut got) = (Framer::new(false), Vec::new());
        f.push(bytes, |_| ()).unwrap();
        f.finish(|m| got = m.to_vec());
        got
    };
    assert_eq!(last(b"one\ntwo"), b"two");
    assert_eq!(last(b"one\n"), b"");
    assert_eq!(last(b"10 not all"), b"");
}

proptest! {
    /// However the bytes are cut into reads, the messages are the same.
    #[test]
    fn the_messages_do_not_depend_on_the_reads(
        messages in prop::collection::vec((prop::collection::vec(any::<u8>(), 1..60), any::<bool>()), 0..12),
        cuts in prop::collection::vec(1usize..40, 1..60),
    ) {
        let (mut stream, mut want) = (Vec::new(), Vec::new());
        for (mut text, counted) in messages {
            if counted {
                stream.extend_from_slice(format!("{} ", text.len()).as_bytes());
                stream.extend_from_slice(&text);
            } else {
                text.retain(|b| !matches!(b, b'\n' | b'\r'));
                text.insert(0, b'<');
                stream.extend_from_slice(&text);
                stream.push(b'\n');
            }
            want.push(text);
        }
        let mut parts = Vec::new();
        let (mut rest, mut sizes) = (&stream[..], cuts.iter().cycle());
        while !rest.is_empty() {
            let (part, left) = rest.split_at(rest.len().min(*sizes.next().unwrap()));
            parts.push(part);
            rest = left;
        }
        prop_assert_eq!(cut(&mut Framer::new(false), &parts), want);
    }

    /// Nothing that is sent makes it panic, or keep more than a message and a read.
    #[test]
    fn any_bytes_are_taken(parts in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..300), 0..20), lines_only: bool) {
        let mut f = Framer::new(lines_only);
        for part in &parts {
            if f.push(part, |m| assert!(!m.is_empty() && m.len() <= MAX_MESSAGE)).is_err() {
                return Ok(());
            }
        }
        f.finish(|m| assert!(!m.is_empty()));
    }
}
