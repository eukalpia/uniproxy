//! The documented command set of management.txt 9.3 and the permission level each one needs.
//!
//! Each entry is the literal part of a command (arguments are left out), so `set server
//! <backend>/<server> state ...` is the entry `set server`. Levels come from the manual where it
//! states one ("restricted ... level admin"). Where the manual is silent they come from the
//! `cli_has_level()` checks in the HAProxy sources; commands that neither mention is set to the
//! conservative level of its family (`show` reads are `user`, changes are `admin`).

use crate::level::Level;

const U: Level = Level::User;
const O: Level = Level::Operator;
const A: Level = Level::Admin;

/// Every command of the 9.3 manual, with its required level, and one of our own: `clear cache`.
pub const DOCUMENTED: &[(&str, Level)] = &[
    ("abort ssl ca-file", A),
    ("abort ssl cert", A),
    ("abort ssl crl-file", A),
    ("acme challenge_ready", A),
    ("acme renew", A),
    ("acme status", A),
    ("add acl", A),
    ("add backend", A),
    ("add map", A),
    ("add server", A),
    ("add ssl ca-file", A),
    ("add ssl crt-list", A),
    ("add ssl ech", A),
    ("add ssl jwt", A),
    ("clear acl", A),
    ("clear cache", A),
    ("clear counters", O),
    ("clear counters all", A),
    ("clear counters server", A),
    ("clear map", A),
    ("clear table", O),
    ("commit acl", A),
    ("commit map", A),
    ("commit ssl ca-file", A),
    ("commit ssl cert", A),
    ("commit ssl crl-file", A),
    ("debug counters", A),
    ("debug dev", A),
    ("del acl", A),
    ("del backend", A),
    ("del map", A),
    ("del server", A),
    ("del ssl ca-file", A),
    ("del ssl cert", A),
    ("del ssl crl-file", A),
    ("del ssl crt-list", A),
    ("del ssl ech", A),
    ("del ssl jwt", A),
    ("disable agent", A),
    ("disable dynamic-cookie", A),
    ("disable frontend", A),
    ("disable health", A),
    ("disable server", A),
    ("dump ssl cert", A),
    ("dump stats-file", A),
    ("echo", U),
    ("enable agent", A),
    ("enable dynamic-cookie", A),
    ("enable frontend", A),
    ("enable health", A),
    ("enable server", A),
    ("experimental-mode", A),
    ("expert-mode", A),
    ("get acl", A),
    ("get map", A),
    ("get var", O),
    ("get weight", U),
    ("help", U),
    ("httpclient", A),
    ("kill", A),
    ("new ssl ca-file", A),
    ("new ssl cert", A),
    ("new ssl crl-file", A),
    ("operator", O),
    ("prepare acl", A),
    ("prepare map", A),
    ("prompt", U),
    ("publish backend", O),
    ("purge all servers", A),
    ("purge backend", A),
    ("purge server", A),
    ("quit", U),
    ("set anon", A),
    ("set dynamic-cookie-key", A),
    ("set http-hardening", A),
    ("set map", A),
    ("set maxconn frontend", A),
    ("set maxconn global", A),
    ("set maxconn server", A),
    ("set profiling", A),
    ("set rate-limit", A),
    ("set server", A),
    ("set severity-output", A),
    ("set ssl ca-file", A),
    ("set ssl cert", A),
    ("set ssl crl-file", A),
    ("set ssl ech", A),
    ("set ssl ocsp-response", A),
    ("set ssl tls-key", A),
    ("set table", O),
    ("set timeout cli", A),
    ("set var", O),
    ("set weight", A),
    ("shutdown frontend", A),
    ("shutdown session", A),
    ("shutdown sessions server", A),
    ("show acl", A),
    ("show activity", O),
    ("show anon", U),
    ("show backend", U),
    ("show cache", U),
    ("show cli level", U),
    ("show cli sockets", U),
    ("show default-server", U),
    ("show defaults", U),
    ("show dev", A),
    ("show env", O),
    ("show errors", O),
    ("show events", U),
    ("show fd", O),
    ("show filter", O),
    ("show http-hardening", U),
    ("show info", U),
    ("show libs", O),
    ("show map", A),
    ("show peers", U),
    ("show pools", U),
    ("show profiling", A),
    ("show quic", O),
    ("show resolvers", U),
    ("show schema json", U),
    ("show servers conn", U),
    ("show servers state", U),
    ("show sess", O),
    ("show ssl ca-file", O),
    ("show ssl cert", O),
    ("show ssl crl-file", O),
    ("show ssl crt-list", O),
    ("show ssl ech", O),
    ("show ssl jwt", O),
    ("show ssl ocsp-response", O),
    ("show ssl ocsp-updates", U),
    ("show ssl providers", U),
    ("show ssl sni", O),
    ("show stat", U),
    ("show startup-logs", U),
    ("show table", U),
    ("show peers", U),
    ("show tasks", U),
    ("show threads", U),
    ("show tls-keys", A),
    ("show trace", U),
    ("show version", U),
    ("show vrrp", U), // of UniProxy, not of the manual
    ("trace", A),
    ("unpublish backend", O),
    ("update ssl ocsp-response", A),
    ("user", U),
    ("wait", A),
];

/// Looks up the longest documented command that is a word-prefix of `words`. Returns the
/// documented name and its level.
pub fn longest_match(words: &[&str]) -> Option<(&'static str, Level)> {
    let mut best: Option<(&'static str, Level)> = None;
    for &(name, level) in DOCUMENTED {
        let n = name.split(' ').count();
        if n > words.len() {
            continue;
        }
        let matches = name.split(' ').zip(words).all(|(a, b)| a == *b);
        if matches && best.is_none_or(|(b, _)| name.split(' ').count() > b.split(' ').count()) {
            best = Some((name, level));
        }
    }
    best
}

/// The level needed for a documented command name, given as a string that may carry arguments
/// (`"set server agent-addr"` resolves to `set server`). `None` when no documented name prefixes it.
pub fn level_of(name: &str) -> Option<Level> {
    let words: Vec<&str> = name.split_whitespace().collect();
    longest_match(&words).map(|(_, level)| level)
}

/// Documented names that start with `first` (used for "maybe one of the following" help).
pub fn with_first_word<'a>(first: &'a str) -> impl Iterator<Item = &'static str> + 'a {
    DOCUMENTED
        .iter()
        .map(|(n, _)| *n)
        .filter(move |n| n.split(' ').next() == Some(first))
}
