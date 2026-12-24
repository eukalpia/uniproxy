//! The directory listing page.

use uniproxy_files::{Entry, listing};

fn entry(name: &[u8], dir: bool) -> Entry {
    Entry { name: name.to_vec(), dir, len: 7, modified: 784_111_777 }
}

#[test]
fn directories_come_first_then_by_name() {
    let mut entries = vec![entry(b"b.txt", false), entry(b"z", true), entry(b"a.txt", false), entry(b"A", true)];
    let html = listing(b"/", &mut entries);
    let pos = |s: &str| html.find(s).unwrap_or_else(|| panic!("{s} missing"));
    assert!(pos("href=\"./A/\"") < pos("href=\"./z/\""));
    assert!(pos("href=\"./z/\"") < pos("href=\"./a.txt\""));
    assert!(pos("href=\"./a.txt\"") < pos("href=\"./b.txt\""));
    assert_eq!(entries[0].name, b"A");
}

#[test]
fn a_parent_link_except_at_the_root() {
    assert!(!listing(b"/", &mut Vec::new()).contains("href=\"../\""));
    assert!(listing(b"/a/", &mut Vec::new()).contains("href=\"../\""));
}

#[test]
fn a_page_is_html5_without_script() {
    let html = listing(b"/a/", &mut vec![entry(b"x", false)]);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<meta charset=\"utf-8\">"));
    assert!(html.contains("color-scheme: light dark"));
    assert!(!html.to_ascii_lowercase().contains("<script"));
}

#[test]
fn names_are_escaped_in_the_text_and_encoded_in_the_link() {
    let name = b"a\"b<c>&d#e?f%g h:i";
    let html = listing(b"/", &mut vec![entry(name, false)]);
    assert!(html.contains("href=\"./a%22b%3Cc%3E%26d%23e%3Ff%25g%20h:i\""), "{html}");
    assert!(html.contains(">a&quot;b&lt;c&gt;&amp;d#e?f%g h:i</a>"), "{html}");
}

#[test]
fn a_colon_name_stays_relative() {
    let html = listing(b"/", &mut vec![entry(b"javascript:x", false)]);
    assert!(html.contains("href=\"./javascript:x\""), "{html}");
}

#[test]
fn bytes_that_are_not_utf8_are_shown_lossily_and_linked_exactly() {
    let html = listing(b"/", &mut vec![entry(b"\xff\xfe", false)]);
    assert!(html.contains("href=\"./%FF%FE\""), "{html}");
    assert!(html.contains('\u{fffd}'), "{html}");
}

#[test]
fn sizes_and_dates_are_shown() {
    let html = listing(b"/", &mut vec![entry(b"f", false), entry(b"d", true)]);
    assert!(html.contains("<td class=\"n\">7</td>"), "{html}");
    assert!(html.contains("<td class=\"n\">-</td>"), "{html}");
    assert!(html.contains("Sun, 06 Nov 1994 08:49:37 GMT"), "{html}");
}
