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
    let expr_slots = expr_positions(&d.words);
    let is_acl = d.words.first().is_some_and(|w| w.is("acl"));
    for (i, word) in d.words.iter().enumerate() {
        let cur_place = place;
        place = place.after(&word.text);
        let rewrite = if is_acl {
            // `acl <name> <sample_expr> [flags...] [patterns...]`: only word 2 is a fetch expr.
            if i == 2 { Rewrite::Expr } else { Rewrite::None }
        } else {
            match cur_place {
                Place::Names => Rewrite::None,
                Place::BraceExpr if word.text != "}" => Rewrite::Expr,
                Place::BraceExpr | Place::BraceRest => Rewrite::None,
                Place::Rule => {
                    if place != Place::Rule {
                        Rewrite::None
                    } else if expr_slots.contains(&i) {
                        Rewrite::Expr
                    } else {
                        Rewrite::Format
                    }
                }
            }
        };
        let fill = |text: &str| match rewrite {
            Rewrite::None => text.to_owned(),
            Rewrite::Expr => filled(text, own),
            Rewrite::Format => filled_fmt(text, own),
        };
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

#[derive(Clone, Copy)]
enum Rewrite {
    None,
    Expr,
    Format,
}

/// Where in a rule a word stands.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    /// Before `if`/`unless`.
    Rule,
    /// In the condition, among ACL names.
    Names,
    /// Immediately after `{` in an inline ACL: the sample expression itself.
    BraceExpr,
    /// Inside `{ ... }` after the sample expression: flags and literal patterns.
    BraceRest,
}

impl Place {
    fn after(self, word: &str) -> Place {
        match (self, word) {
            (Place::Rule, "if" | "unless") | (Place::BraceExpr | Place::BraceRest, "}") => Place::Names,
            (Place::Names, word) if word.ends_with('{') => Place::BraceExpr,
            (Place::BraceExpr, _) => Place::BraceRest,
            _ => self,
        }
    }
}

/// Which word is the key of a `track-sc0`.
fn tracked_key(words: &[Word]) -> Option<usize> {
    let action = words.iter().take(3).position(|w| w.text.starts_with("track-sc"))?;
    (action > 0 && action + 1 < words.len()).then_some(action + 1)
}

/// Word indices before `if`/`unless` that hold a bare HAProxy sample expression (rather than a
/// literal pattern or `%[...]` format string).
fn expr_positions(words: &[Word]) -> Vec<usize> {
    let mut out = Vec::new();
    let cond_at = words.iter().position(|w| w.is("if") || w.is("unless")).unwrap_or(words.len());
    let head = &words[..cond_at];
    let Some(kw) = head.first().map(|w| w.text.as_str()) else { return out };
    if let Some(idx) = tracked_key(head) {
        out.push(idx);
    }
    match kw {
        "stick" => {
            if head.get(1).is_some_and(|w| matches!(w.text.as_str(), "match" | "on" | "store-request" | "store-response"))
                && head.len() > 2
            {
                out.push(2);
            }
        }
        "balance" => {
            if head.get(1).is_some_and(|w| w.is("hash")) && head.len() > 2 {
                out.push(2);
            }
        }
        "server" | "default-server" | "server-template" => {
            for (i, w) in head.iter().enumerate().take(head.len().saturating_sub(1)).skip(1) {
                if matches!(w.text.as_str(), "sni" | "pool-conn-name") {
                    out.push(i + 1);
                }
            }
        }
        "http-request" | "http-response" | "http-after-response" | "quic-initial"
        | "tcp-request" | "tcp-response" => {
            let act_idx = if matches!(kw, "tcp-request" | "tcp-response") { 2 } else { 1 };
            let Some(act) = head.get(act_idx).map(|w| w.text.as_str()) else { return out };
            let one_arg = matches!(
                act,
                "set-src"
                    | "set-src-port"
                    | "set-dst"
                    | "set-dst-port"
                    | "set-mark"
                    | "set-tos"
                    | "set-fc-mark"
                    | "set-bc-mark"
                    | "set-fc-tos"
                    | "set-bc-tos"
                    | "set-nice"
                    | "set-log-level"
                    | "set-priority-class"
                    | "set-priority-offset"
                    | "capture"
            ) || act.starts_with("set-var(")
                || act.starts_with("sc-add-gpc")
                || act.starts_with("sc-set-gpt")
                || act.starts_with("do-resolve(");
            if one_arg && act_idx + 1 < head.len() {
                out.push(act_idx + 1);
            } else if act == "set-timeout" && act_idx + 2 < head.len() {
                out.push(act_idx + 2);
            } else if act == "set-bandwidth-limit" {
                for (i, w) in head.iter().enumerate().take(head.len().saturating_sub(1)).skip(act_idx + 2) {
                    if matches!(w.text.as_str(), "limit" | "period") {
                        out.push(i + 1);
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// Rewrites only `%[...]` sample expressions inside a format string, leaving literal text alone.
fn filled_fmt(text: &str, own: &str) -> String {
    if !text.contains("%[") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find("%[") {
        let (before, after_open) = rest.split_at(open + 2);
        out += before;
        let Some(close) = after_open.find(']') else {
            out += after_open;
            return out;
        };
        let (expr, after_close) = after_open.split_at(close);
        out += &filled(expr, own);
        out.push(']');
        rest = &after_close[1..];
    }
    out + rest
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
            ("http-request set-var(txn.hits) src_http_req_cnt", "http-request set-var(txn.hits) src_http_req_cnt(web)"),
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
            // ACLs may have the names of fetches, and literal patterns/paths must never be rewritten.
            "acl src_conn_rate src 10.0.0.0/8",
            "acl block_internal path_beg /table_cnt",
            "http-request deny if { path /admin/in_table }",
            "http-request deny if src_conn_rate",
            "http-request set-header X-Note \"table_cnt\"",
        ] {
            assert_eq!(text(line), line);
        }
    }
}
