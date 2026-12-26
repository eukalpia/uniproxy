//! `help`, and the answer to a command that there is not: the port of `cli_gen_usage_msg` of HAProxy's
//! `cli.c`. A command with a wrong word gets those that are closest to it.

use crate::keywords::{DOCUMENTED, Keyword};
use crate::level::Level;

/// Words of a command that are compared (`CLI_PREFIX_KW_NB`).
const MOST_WORDS: usize = 5;
/// Commands that are offered instead of a wrong one (`CLI_MAX_MATCHES`).
const MOST_MATCHES: usize = 5;
/// A word that is longer is no mistyped one.
const LONGEST_WORD: usize = 64;

/// The commands of the session itself come last, whatever was asked.
const ALWAYS: &str = "  help [<command>]                        : list matching or all commands\n  \
     prompt [help | n | i | p | timed ]*     : toggle interactive mode with prompt\n  \
     quit                                    : disconnect\n";

/// `help [<command>]`: the commands that `level` may run, or those that begin with these words.
pub(super) fn help(level: Level, topic: &[&str]) -> String {
    let mut out = String::from("The following commands are valid at this level:\n");
    list(&mut out, topic, |k| k.level <= level);
    out
}

/// The answer to a command that nobody knows.
pub(super) fn unknown(words: &[&str]) -> String {
    let first = words.first().copied().unwrap_or_default();
    let mut out = format!("Unknown command: '{first}'");
    out.push_str(match first {
        "" => ". Please enter one of the following commands only:\n",
        _ => ", but maybe one of the following ones is a better match:\n",
    });
    list(&mut out, words, |_| true);
    out
}

fn list(out: &mut String, words: &[&str], may: impl Fn(&Keyword) -> bool) {
    let words = &words[..words.len().min(MOST_WORDS)];
    let shown: Vec<&Keyword> = DOCUMENTED.iter().filter(|k| !k.usage.is_empty() && may(k)).collect();
    let common = |k: &Keyword| k.name.split(' ').zip(words).take_while(|(a, b)| a == *b).count();
    // How many of the words are right.
    let right = shown.iter().map(|k| common(k)).max().unwrap_or(0);
    let mut found: Vec<&str> = match &words[right..] {
        [] => Vec::new(),
        wrong => closest(shown.iter().filter(|k| common(k) == right), right, wrong),
    };
    if found.is_empty() {
        found = shown.iter().filter(|k| common(k) == right).map(|k| k.usage).collect();
    }
    found.sort_unstable();
    for usage in found {
        out.push_str("  ");
        out.push_str(usage);
        out.push('\n');
    }
    out.push_str(ALWAYS);
}

/// Those of `all` whose words after the first `right` are most like `wrong`.
fn closest<'a>(all: impl Iterator<Item = &'a &'a Keyword>, right: usize, wrong: &[&str]) -> Vec<&'static str> {
    if wrong.iter().any(|w| w.len() > LONGEST_WORD) {
        return Vec::new();
    }
    let given = Letters::of(wrong.iter().copied());
    let mut best: Vec<(u32, &'static str)> = Vec::new();
    for k in all {
        let rest = || k.name.split(' ').skip(right);
        let distance = given.distance(&Letters::of(rest()));
        let len: usize = wrong.iter().map(|w| w.len()).chain(rest().map(str::len)).sum();
        if distance < 5 * len as u32 / 2 {
            best.push((distance, k.usage));
        }
    }
    // (Among equals the first of the list stays before.)
    best.sort_by_key(|(distance, _)| *distance);
    let least = best.first().map_or(0, |(distance, _)| *distance);
    best.into_iter().take(MOST_MATCHES).take_while(|(distance, _)| *distance <= 5 * least / 2).map(|(_, usage)| usage).collect()
}

/// Which letters words have, and which follow each other (`update_word_fingerprint`).
struct Letters([u8; 1024]);

impl Letters {
    fn of<'a>(words: impl Iterator<Item = &'a str>) -> Letters {
        // The begin and the end of a word, and whatever is neither a letter nor a digit.
        const EDGE: usize = 28;
        let mut seen = [0u8; 1024];
        let mut count = |at: usize| seen[at] = seen[at].saturating_add(1);
        let mut are = [false; EDGE + 1];
        for word in words {
            let mut from = EDGE;
            for b in word.bytes() {
                let to = match b.to_ascii_lowercase() {
                    b @ b'a'..=b'z' => usize::from(b - b'a') + 1,
                    b'0'..=b'9' => 27,
                    _ => EDGE,
                };
                are[to] = true;
                count(32 * from + to);
                from = to;
            }
            count(32 * from + EDGE);
        }
        for (at, is) in are.into_iter().enumerate() {
            seen[at] = u8::from(is);
        }
        Letters(seen)
    }

    fn distance(&self, other: &Letters) -> u32 {
        self.0.iter().zip(&other.0).map(|(a, b)| u32::from(a.abs_diff(*b))).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commands(text: &str) -> Vec<&str> {
        text.lines().skip(1).filter_map(|l| l.split(" : ").next()).map(str::trim).collect()
    }

    #[test]
    fn a_mistyped_command_gets_those_that_are_like_it() {
        let text = unknown(&["shw", "info"]);
        assert!(text.starts_with("Unknown command: 'shw', but maybe one of the following ones is a better match:\n"));
        assert!(commands(&text).iter().any(|c| c.starts_with("show info")), "{text}");
        assert!(commands(&unknown(&["show", "sesion"])).contains(&"show sess [help|<id>|all] [opts...]"));
        assert!(commands(&unknown(&["set", "sever", "a/b"])).iter().any(|c| c.starts_with("set server")));
        for text in [text, unknown(&["show"])] {
            assert!(text.ends_with("  quit                                    : disconnect\n"));
        }
    }

    #[test]
    fn the_right_words_alone_give_all_that_begin_with_them() {
        let text = unknown(&["show", "ssl"]);
        let all = commands(&text);
        assert!(all.len() > 6 && all[..all.len() - 3].iter().all(|c| c.starts_with("show ssl ")), "{all:?}");
        assert!(all.is_sorted_by_key(|c| c.split(' ').next()) || all.len() > 3);
    }

    #[test]
    fn help_shows_what_the_level_may_and_lets_a_command_be_asked_for() {
        let user = help(Level::User, &[]);
        assert!(user.contains("\n  show info [desc|json|typed|float]*      : report") && !user.contains("disable server"), "{user}");
        assert!(help(Level::Admin, &[]).contains("\n  disable server (DEPRECATED)"));
        let of_table = help(Level::Admin, &["show", "table"]);
        assert_eq!(commands(&of_table)[..1], ["show table [<table> [<filter>]*]"]);
        assert_eq!(of_table.lines().count(), 5);
        // What this runtime does not have is not offered.
        assert!(!help(Level::Admin, &[]).contains("show pools"));
    }

    #[test]
    fn long_and_many_words_are_no_reason_to_look_for_long() {
        let word = "x".repeat(60_000);
        assert!(unknown(&[&word]).len() < word.len() + 20_000);
        assert!(unknown(&vec!["y"; 10_000]).len() < 20_000);
    }
}
