//! `traceparent` and `tracestate`.

use proptest::prelude::*;
use uniproxy_trace::context::{Parent, parse_traceparent, traceparent, tracestate};

const GOOD: &[u8] = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

fn state(fields: &[&str]) -> Option<String> {
    tracestate(fields.iter().map(|f| f.as_bytes())).map(|s| String::from_utf8(s).unwrap())
}

#[test]
fn the_example_of_the_recommendation() {
    let parent = parse_traceparent(GOOD).unwrap();
    assert_eq!(parent.trace_id[..4], [0x4b, 0xf9, 0x2f, 0x35]);
    assert_eq!(parent.span_id, [0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7]);
    assert!(parent.sampled());
    assert_eq!(traceparent(&parent.trace_id, &parent.span_id, true), GOOD);
    assert_eq!(traceparent(&parent.trace_id, &parent.span_id, false)[52..], *b"-00");
}

#[test]
fn what_is_not_a_traceparent() {
    let text = std::str::from_utf8(GOOD).unwrap();
    let cases = [
        String::new(),
        text[..54].to_owned(),
        format!("{text}0"),
        format!("{text}-more"),
        format!("ff{}", &text[2..]),
        format!("0g{}", &text[2..]),
        text.to_uppercase(),
        text.replace('-', "_"),
        format!("00-{}{}", "0".repeat(32), &text[35..]),
        format!("{}{}{}", &text[..36], "0".repeat(16), &text[52..]),
        format!("{}zz", &text[..53]),
        format!("{}+1", &text[..53]),
    ];
    for case in cases {
        assert_eq!(parse_traceparent(case.as_bytes()), None, "{case}");
    }
}

#[test]
fn a_later_version_is_read_by_the_fields_of_the_first() {
    let text = std::str::from_utf8(GOOD).unwrap();
    let later = format!("01{}", &text[2..]);
    let parent = parse_traceparent(later.as_bytes()).unwrap();
    assert_eq!(parse_traceparent(format!("{later}-what-comes").as_bytes()), Some(parent));
    assert_eq!(parse_traceparent(format!("{later}what").as_bytes()), None);
}

/// The list goes on to the server as it is: it is text, or nothing.
#[test]
fn a_tracestate_has_no_line_ends() {
    assert_eq!(state(&["a=1 ,\tb=2\t", " c=3"]).as_deref(), Some("a=1 ,\tb=2\t, c=3"));
    for bad in ["a=1\r\n", "\na=1", "a=1,\r", "a=1\x0c,b=2", "a=1\r\nx: y", "\r\n"] {
        assert_eq!(state(&[bad]), None, "{bad:?}");
    }
}

#[test]
fn tracestate_lists() {
    assert_eq!(state(&["rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"]).as_deref(), Some("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"));
    assert_eq!(state(&["a=1 , b=2", "c@sys=3"]).as_deref(), Some("a=1 , b=2,c@sys=3"));
    assert_eq!(state(&["1a=1,2b@sys=3"]).as_deref(), Some("1a=1,2b@sys=3"), "a vendor whose key begins with a digit costs nobody the list");
    assert_eq!(state(&["a=1,,"]).as_deref(), Some("a=1,,"));
    let thirty_two: Vec<String> = (0..32).map(|i| format!("k{i}=v")).collect();
    assert!(state(&[&thirty_two.join(",")]).is_some(), "as many as a list may have");
    let thirty_three: Vec<String> = (0..33).map(|i| format!("k{i}=v")).collect();
    let long_value = format!("a={}", "v".repeat(257));
    let long_key = format!("{}=1", "k".repeat(257));
    for bad in ["", " ", "a", "A=1", "a=", "=1", "a=1=2", "a=1,a=2", "a@=1", "@s=1", "a@S=1", "a=\u{1}", "a=é", thirty_three.join(",").as_str(), &long_value, &long_key] {
        assert_eq!(state(&[bad]), None, "{bad:?}");
    }
}

proptest! {
    #[test]
    fn any_bytes_are_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        if let Some(Parent { trace_id, span_id, flags }) = parse_traceparent(&bytes) {
            // What was read is in the bytes.
            prop_assert_eq!(&traceparent(&trace_id, &span_id, flags & 1 != 0)[3..52], &bytes[3..52]);
        }
        if let Some(out) = tracestate(std::iter::once(bytes.as_slice())) {
            prop_assert_eq!(&out, &bytes);
        }
    }

    #[test]
    fn what_is_written_is_read(trace in any::<[u8; 16]>(), span in any::<[u8; 8]>(), sampled in any::<bool>()) {
        prop_assume!(trace != [0; 16] && span != [0; 8]);
        let read = parse_traceparent(&traceparent(&trace, &span, sampled)).unwrap();
        prop_assert_eq!((read.trace_id, read.span_id, read.sampled()), (trace, span, sampled));
    }
}
