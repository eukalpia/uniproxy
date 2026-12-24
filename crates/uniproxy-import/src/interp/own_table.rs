//! The table that a section's rules leave out. In HAProxy every section has a table of its own, which
//! is meant where a rule names none: `track-sc0 src`, `src_conn_rate gt 10`. Here all tables have
//! names, so that of the section is written into the directives before anything reads them.

use std::borrow::Cow;

use uniproxy_acl::stick::takes_table;

use crate::lexer::Word;
use crate::sections::Directive;

/// `d` with the table `own` where it names none.
pub(super) fn named<'a>(d: &'a Directive, own: &str) -> Cow<'a, Directive> {
    let mut pieces: Vec<(String, String)> = Vec::with_capacity(d.words.len() + 2);
    let mut place = Place::Rule;
    let tracks = tracked_key(&d.words);
    for (i, word) in d.words.iter().enumerate() {
        place = place.after(&word.text);
        // The name of an `acl` line, and the names of ACLs in a condition, are nobody's tables.
        let is_name = place == Place::Names || (i == 1 && d.words[0].is("acl"));
        let fill = |text: &str| if is_name { text.to_owned() } else { filled(text, own) };
        pieces.push((fill(&word.text), fill(&d.src[word.start..word.end])));
        if tracks == Some(i) && !d.words.get(i + 1).is_some_and(|w| w.is("table")) {
            pieces.extend(["table", own].map(|w| (w.to_owned(), w.to_owned())));
        }
    }
    if pieces.len() == d.words.len() && pieces.iter().zip(&d.words).all(|((text, _), word)| *text == word.text) {
        return Cow::Borrowed(d);
    }
    let (mut words, mut src) = (Vec::with_capacity(pieces.len()), String::new());
    for (text, written) in pieces {
        if !src.is_empty() {
            src.push(' ');
        }
        let start = src.len();
        src += &written;
        words.push(Word { text, start, end: src.len() });
    }
    Cow::Owned(Directive { line: d.line, words, src })
}

/// Where in a rule a word stands.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// Before the condition.
    Rule,
    /// In the condition, among the names of ACLs.
    Names,
    /// In the condition, between braces.
    Braces,
}

impl Place {
    fn after(self, word: &str) -> Place {
        match (self, word) {
            (Place::Rule, "if" | "unless") | (Place::Braces, "}") => Place::Names,
            (Place::Names, word) if word.ends_with('{') => Place::Braces,
            _ => self,
        }
    }
}

/// Which word is the key of a `track-sc0`.
fn tracked_key(words: &[Word]) -> Option<usize> {
    let action = words.iter().take(3).position(|w| w.text.starts_with("track-sc"))?;
    (action > 0 && action + 1 < words.len()).then_some(action + 1)
}

/// `text` with `(own)` after every fetch and converter in it that needs a table and has none.
fn filled(text: &str, own: &str) -> String {
    let is_part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(is_part) {
        let (before, from) = rest.split_at(start);
        let (name, after) = from.split_at(from.find(|c| !is_part(c)).unwrap_or(from.len()));
        out += before;
        out += name;
        rest = after;
        if takes_table(name) && (!after.starts_with('(') || after.starts_with("()")) {
            out += &format!("({own})");
            rest = after.strip_prefix("()").unwrap_or(after);
        }
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(line: &str) -> String {
        let split = crate::lexer::split(line, &crate::env::Env::default()).unwrap();
        let d = Directive { line: 1, words: split.words, src: split.src };
        let named = named(&d, "web");
        assert_eq!(named.words.iter().map(|w| &named.src[w.start..w.end]).collect::<Vec<_>>().join(" "), named.tail(0));
        named.tail(0).to_owned()
    }

    #[test]
    fn what_names_no_table_means_that_of_the_section() {
        for (line, expected) in [
            ("http-request track-sc0 src", "http-request track-sc0 src table web"),
            ("http-request track-sc0 src if !ok", "http-request track-sc0 src table web if !ok"),
            ("tcp-request connection track-sc1 src,ipmask(24)", "tcp-request connection track-sc1 src,ipmask(24) table web"),
            ("acl fast src_conn_rate gt 10", "acl fast src_conn_rate(web) gt 10"),
            ("acl fast src_conn_rate() gt 10", "acl fast src_conn_rate(web) gt 10"),
            ("acl known src,in_table", "acl known src,in_table(web)"),
            ("http-request deny if { src_get_gpc0 gt 0 } || !{ src,in_table }", "http-request deny if { src_get_gpc0(web) gt 0 } || !{ src,in_table(web) }"),
            ("http-request set-header X-Rate \"%[src_http_req_rate] a day\"", "http-request set-header X-Rate \"%[src_http_req_rate(web)] a day\""),
        ] {
            assert_eq!(text(line), expected);
        }
    }

    #[test]
    fn everything_else_stays_as_it_is() {
        for line in [
            "http-request track-sc0 src table marks",
            "acl fast src_conn_rate(marks) gt 10",
            // Nothing of a table, or HAProxy takes none for it.
            "acl low src_port lt 1024",
            "acl near src_is_local",
            "http-request deny if { sc0_http_req_rate gt 5 }",
            "http-request deny if { src_get_gpc(3) gt 0 }",
            // ACLs may have the names of fetches.
            "acl src_conn_rate src 10.0.0.0/8",
            "http-request deny if src_conn_rate",
        ] {
            assert_eq!(text(line), line);
        }
    }
}
