//! The SMTP dialogue of an alert and the text of the mail, without a network: what the state
//! machine says to each reply, and what it refuses.

use uniproxy_core::mail::message::{self, Outgoing};
use uniproxy_core::mail::smtp::{Dialogue, MAX_BUFFERED, MAX_LINE, Step};

fn dialogue(data: &[u8]) -> Dialogue {
    Dialogue::new("lb1", "proxy@example.com", &["ops@example.com".to_string(), "dba@example.com".to_string()], data).unwrap()
}

fn written(step: Step) -> String {
    match step {
        Step::Write(b) => String::from_utf8(b).unwrap(),
        other => panic!("expected a command, got {other:?}"),
    }
}

/// Feeds `reply` and returns the command it makes.
fn say(d: &mut Dialogue, reply: &str) -> String {
    written(d.feed(reply.as_bytes()))
}

#[test]
fn a_good_dialogue_sends_each_command_in_turn_and_ends_with_quit() {
    let mut d = dialogue(b"Subject: x\r\n\r\nhello\r\n");
    assert_eq!(d.feed(&[]), Step::Wait, "nothing is sent before the greeting");
    assert_eq!(say(&mut d, "220 mail.test ready\r\n"), "EHLO lb1\r\n");
    assert_eq!(say(&mut d, "250 mail.test\r\n"), "MAIL FROM:<proxy@example.com>\r\n");
    assert_eq!(say(&mut d, "250 2.1.0 ok\r\n"), "RCPT TO:<ops@example.com>\r\n");
    assert_eq!(say(&mut d, "250 2.1.5 ok\r\n"), "RCPT TO:<dba@example.com>\r\n");
    assert_eq!(say(&mut d, "250 2.1.5 ok\r\n"), "DATA\r\n");
    assert_eq!(say(&mut d, "354 go ahead\r\n"), "Subject: x\r\n\r\nhello\r\n.\r\n");
    assert_eq!(d.feed(b"250 2.0.0 queued\r\n"), Step::Delivered(b"QUIT\r\n".to_vec()));
    assert_eq!(d.feed(b"221 bye\r\n"), Step::Wait, "nothing more is read after the end");
    assert_eq!(d.closed(), None);
}

#[test]
fn a_multi_line_reply_is_one_reply_with_the_code_of_its_lines() {
    let mut d = dialogue(b"x\r\n");
    assert_eq!(d.feed(b"220-mail.test\r\n220-ESMTP\r\n220 ready\r\n"), Step::Write(b"EHLO lb1\r\n".to_vec()));
    // The extension lines of EHLO are read and ignored, up to the last line with a space.
    let step = d.feed(b"250-mail.test\r\n250-SIZE 35882577\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n");
    assert_eq!(written(step), "MAIL FROM:<proxy@example.com>\r\n");
}

#[test]
fn a_reply_that_comes_in_pieces_is_waited_for() {
    let mut d = dialogue(b"x\r\n");
    let greeting = b"220 mail.test ready\r\n";
    for chunk in greeting.chunks(3) {
        match d.feed(chunk) {
            Step::Wait => {}
            Step::Write(_) => assert_eq!(chunk.last(), Some(&b'\n')),
            other => panic!("{other:?}"),
        }
    }
    // A reply without its last byte is not a reply yet.
    assert_eq!(d.feed(b"250 mail.test\r"), Step::Wait);
    assert_eq!(d.feed(b"\n"), Step::Write(b"MAIL FROM:<proxy@example.com>\r\n".to_vec()));
}

#[test]
fn one_byte_at_a_time_gives_the_same_dialogue() {
    let replies = b"220 ok\r\n250 ok\r\n250 ok\r\n250 ok\r\n250 ok\r\n354 go\r\n250 ok\r\n";
    let mut d = dialogue(b"Subject: s\r\n\r\nbody\r\n");
    let mut commands = Vec::new();
    for b in replies {
        match d.feed(std::slice::from_ref(b)) {
            Step::Wait => {}
            Step::Write(c) => commands.push(String::from_utf8(c).unwrap()),
            Step::Delivered(_) => {}
            Step::Failed(why) => panic!("{why}"),
        }
    }
    // EHLO, MAIL, RCPT, RCPT, DATA, then the message.
    assert_eq!(commands.len(), 6);
    assert_eq!(commands[5], "Subject: s\r\n\r\nbody\r\n.\r\n");
}

#[test]
fn replies_that_came_in_one_read_are_handled_one_at_a_time() {
    let mut d = dialogue(b"x\r\n");
    assert_eq!(written(d.feed(b"220 a\r\n250 b\r\n")), "EHLO lb1\r\n");
    assert_eq!(written(d.feed(&[])), "MAIL FROM:<proxy@example.com>\r\n", "the second reply was waiting");
    assert_eq!(d.feed(&[]), Step::Wait);
}

#[test]
fn a_refused_recipient_fails_with_the_server_s_words() {
    let mut d = dialogue(b"x\r\n");
    say(&mut d, "220 hi\r\n");
    say(&mut d, "250 hi\r\n");
    say(&mut d, "250 ok\r\n");
    match d.feed(b"550 5.1.1 user unknown\r\n") {
        Step::Failed(why) => {
            assert!(why.contains("RCPT TO"), "{why}");
            assert!(why.contains("550 5.1.1 user unknown"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(d.feed(b"250 ok\r\n"), Step::Wait, "a failed dialogue reads nothing more");
}

#[test]
fn temporary_failures_and_a_closing_server_fail_too() {
    for replies in [
        "421 4.7.0 closing\r\n",
        "220 hi\r\n421 closing\r\n",
        "220 hi\r\n451 try later\r\n",
        "220 hi\r\n250 a\r\n250 b\r\n250 c\r\n250 d\r\n354 go\r\n554 no\r\n",
    ] {
        let mut d = dialogue(b"x\r\n");
        let failed = replies.split_inclusive('\n').find_map(|line| match d.feed(line.as_bytes()) {
            Step::Failed(why) => Some(why),
            _ => None,
        });
        let why = failed.unwrap_or_else(|| panic!("{replies:?} was accepted"));
        assert!(!why.is_empty(), "{replies:?}");
    }
}

#[test]
fn a_wrong_greeting_fails_before_any_command() {
    let mut d = dialogue(b"x\r\n");
    match d.feed(b"554 no service here\r\n") {
        Step::Failed(why) => assert!(why.contains("554 no service here"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn hostile_replies_are_refused_without_growing_memory() {
    // A line that never ends.
    let mut d = dialogue(b"x\r\n");
    let junk = vec![b'a'; MAX_BUFFERED + 1];
    assert!(matches!(d.feed(&junk), Step::Failed(_)));

    // A line that is too long, even with its end.
    let mut d = dialogue(b"x\r\n");
    let mut long = b"220 ".to_vec();
    long.extend(std::iter::repeat_n(b'x', MAX_LINE));
    long.extend_from_slice(b"\r\n");
    assert!(matches!(d.feed(&long), Step::Failed(why) if why.contains("too long")));

    // No code, a bad separator, or a code that changes inside one reply.
    for bad in ["hello\r\n", "22 x\r\n", "220x y\r\n", "\r\n", "250-a\r\n251 b\r\n"] {
        let mut d = dialogue(b"x\r\n");
        say(&mut d, "220 hi\r\n");
        match d.feed(bad.as_bytes()) {
            Step::Failed(_) => {}
            other => panic!("{bad:?}: {other:?}"),
        }
    }

    // A reply of too many lines, each a continuation.
    let mut d = dialogue(b"x\r\n");
    let many = "250-more\r\n".repeat(100);
    assert!(matches!(d.feed(many.as_bytes()), Step::Failed(why) if why.contains("too many lines")));
}

#[test]
fn the_text_of_a_reply_is_printable_and_short() {
    let mut d = dialogue(b"x\r\n");
    say(&mut d, "220 hi\r\n");
    let text = format!("550 bad\x1b[31m\t{}\r\n", "z".repeat(500));
    match d.feed(text.as_bytes()) {
        Step::Failed(why) => {
            assert!(why.len() < 400, "{} bytes", why.len());
            assert!(!why.contains('\x1b') && !why.contains('\t'), "{why:?}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_dot_at_the_start_of_a_line_is_doubled_and_the_end_is_a_lone_dot() {
    let mut d = dialogue(b".first\r\nmid.dle\r\n.\r\nlast");
    // EHLO, MAIL, and the two recipients: four replies of 250, then DATA gets 354.
    say(&mut d, "220 x\r\n");
    for _ in 0..4 {
        say(&mut d, "250 x\r\n");
    }
    let data = say(&mut d, "354 go\r\n");
    assert_eq!(data, "..first\r\nmid.dle\r\n..\r\nlast\r\n.\r\n");
}

#[test]
fn a_closed_connection_says_where_the_dialogue_was() {
    let mut d = dialogue(b"x\r\n");
    say(&mut d, "220 hi\r\n");
    assert_eq!(d.closed().as_deref(), Some("the connection was closed at EHLO"));
}

#[test]
fn an_address_that_could_end_a_command_is_refused_at_the_start() {
    for (from, to, host) in [
        ("a@b.c\r\nRSET", "x@y.z", "lb1"),
        ("a@b.c", "x@y.z>", "lb1"),
        ("a@b.c", "x@y.z\r\nDATA", "lb1"),
        ("a b@c.d", "x@y.z", "lb1"),
        ("a@b.c", "x@y.z", "lb1\r\n"),
        ("", "x@y.z", "lb1"),
    ] {
        assert!(Dialogue::new(host, from, &[to.to_string()], b"x").is_err(), "{from:?} {to:?} {host:?}");
    }
    assert!(Dialogue::new("lb1", "a@b.c", &[], b"x").is_err(), "no recipient");
}

#[test]
fn the_message_is_built_with_the_headers_and_crlf_line_ends() {
    let mail = Outgoing {
        from: "proxy@example.com".into(),
        to: vec!["ops@example.com".into(), "dba@example.com".into()],
        hostname: "lb1".into(),
        when: 1_798_000_000,
        seq: 7,
        text: "Server app/x is DOWN\r\nBcc: someone@else".into(),
    };
    let bytes = message::build(&mail);
    let text = String::from_utf8(bytes).unwrap();
    let head = "From: proxy@example.com\r\nTo: ops@example.com, dba@example.com\r\nDate: Wed, 23 Dec 2026 04:26:40 +0000\r\nSubject: [UniProxy Alert] Server app/x is DOWN  Bcc: someone@else\r\nMessage-ID: <1798000000.7@lb1>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n";
    assert!(text.starts_with(head), "{text}");
    assert!(text.ends_with("Server app/x is DOWN  Bcc: someone@else\r\n"), "{text}");
    assert!(!text.replace("\r\n", "").contains('\n'), "a bare LF: {text:?}");
    assert!(!text.contains("\r\nBcc:"), "a header from the text: {text}");
}

#[test]
fn a_long_text_is_cut_to_a_size_that_no_header_line_can_exceed() {
    let mail = Outgoing { from: "a@b.c".into(), to: vec!["d@e.f".into()], hostname: "h".into(), when: 0, seq: 0, text: "é".repeat(2000) };
    let text = String::from_utf8(message::build(&mail)).unwrap();
    for line in text.split("\r\n") {
        assert!(line.len() <= 998, "{} bytes", line.len());
    }
}

/// A site may have a name that is not ASCII, a header may not (RFC 2047).
#[test]
fn a_subject_that_is_not_ascii_is_encoded() {
    let mail = Outgoing { from: "a@b.c".into(), to: vec!["d@e.f".into()], hostname: "h".into(), when: 0, seq: 0, text: "Server сайт/s1 is DOWN = 100% ?".into() };
    let text = String::from_utf8(message::build(&mail)).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(head.is_ascii(), "{head}");
    assert_eq!(body, "Server сайт/s1 is DOWN = 100% ?\r\n");
    let subject = head.split_once("Subject: ").unwrap().1.split_once("\r\nMessage-ID").unwrap().0;
    let mut read = Vec::new();
    for word in subject.split("\r\n ") {
        assert!(word.len() <= 75, "{word}");
        let coded = word.strip_prefix("=?utf-8?Q?").and_then(|w| w.strip_suffix("?=")).unwrap();
        let mut word = Vec::new();
        let mut bytes = coded.bytes();
        while let Some(b) = bytes.next() {
            word.push(match b {
                b'_' => b' ',
                b'=' => u8::from_str_radix(&String::from_utf8(vec![bytes.next().unwrap(), bytes.next().unwrap()]).unwrap(), 16).unwrap(),
                b => b,
            });
        }
        assert!(std::str::from_utf8(&word).is_ok(), "a character is split: {coded}");
        read.extend(word);
    }
    assert_eq!(String::from_utf8(read).unwrap(), "[UniProxy Alert] Server сайт/s1 is DOWN = 100% ?");
}

#[test]
fn dates_are_rfc_2822_in_utc() {
    assert_eq!(message::rfc2822(0), "Thu, 01 Jan 1970 00:00:00 +0000");
    assert_eq!(message::rfc2822(1_798_000_000), "Wed, 23 Dec 2026 04:26:40 +0000");
    assert_eq!(message::rfc2822(951_782_696), "Tue, 29 Feb 2000 00:04:56 +0000");
    assert_eq!(message::rfc2822(1_830_000_000), "Tue, 28 Dec 2027 13:20:00 +0000");
}
