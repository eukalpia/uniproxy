#![no_main]

//! The `ciphers`, `ciphersuites` and `curves` lists. Each name is read once, names are not repeated,
//! and a list reads as the sum of its words (for the lists without operators), and as itself when
//! written again.

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use uniproxy_tls::{ListRead, read_ciphers, read_ciphersuites, read_curves};

fn unique(read: &ListRead) {
    let set: HashSet<&str> = read.names.iter().copied().collect();
    assert_eq!(set.len(), read.names.len(), "a name is read twice: {read:?}");
    assert!(read.unknown.iter().all(|w| !w.is_empty() && !w.contains(':')), "a word that is not a word: {read:?}");
}

/// For a list without operators: the list reads as its words, one after another, each name once.
fn words_add_up(text: &str, read: &ListRead, reader: fn(&str) -> ListRead) {
    let mut names: Vec<&'static str> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    for word in text.split(':').filter(|w| !w.is_empty()) {
        let one = reader(word);
        assert_eq!(one.names.len() + one.unknown.len(), 1, "a word reads as other than one thing: {word:?}");
        for n in one.names {
            if !names.contains(&n) {
                names.push(n);
            }
        }
        unknown.extend(one.unknown);
    }
    assert_eq!(names, read.names, "the words do not add up to the list");
    assert_eq!(unknown, read.unknown, "the unknown words do not add up to the list");
}

/// A list written again from its names gives the same names.
fn written_again(read: &ListRead, reader: fn(&str) -> ListRead) {
    let text = read.names.join(":");
    let again = reader(&text);
    assert_eq!(again.names, read.names, "the names do not read back: {text:?}");
    assert!(again.unknown.is_empty(), "a name that was read is unknown when written again: {text:?}");
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let text = text.as_ref();

    let suites = read_ciphersuites(text);
    unique(&suites);
    words_add_up(text, &suites, read_ciphersuites);
    written_again(&suites, read_ciphersuites);

    let curves = read_curves(text);
    unique(&curves);
    words_add_up(text, &curves, read_curves);
    written_again(&curves, read_curves);

    let ciphers = read_ciphers(text);
    unique(&ciphers);
    written_again(&ciphers, read_ciphers);

    // A word that is banned at the end of the list takes out every suite that the word names alone.
    if let Some(word) = text.split([':', ',', ' ', ';']).find(|w| !w.is_empty() && !"!-+@".contains(|c: char| w.starts_with(c))) {
        let alone = read_ciphers(word).names;
        let banned = read_ciphers(&format!("{text}:!{word}")).names;
        assert!(banned.iter().all(|n| !alone.contains(n)), "a banned suite is still on the list: {word:?}");
    }
});
