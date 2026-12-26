//! The documented command set of management.txt 9.3: the permission level that each one needs, and what
//! `help` says of it.
//!
//! Each entry is the literal part of a command (arguments are left out), so `set server
//! <backend>/<server> state ...` is the entry `set server`. The levels are those that HAProxy's sources
//! check (`cli_has_level()`), and where they check none, `user`. A few that show something are stricter or
//! laxer here than there: see docs/parity.md.

use crate::level::Level;

const U: Level = Level::User;
const O: Level = Level::Operator;
const A: Level = Level::Admin;

/// A documented command.
#[derive(Debug, Clone, Copy)]
pub struct Keyword {
    pub name: &'static str,
    pub level: Level,
    /// Its line in the output of `help`, as HAProxy words it; empty: it is not listed.
    pub usage: &'static str,
    /// Whether this runtime has it. The others answer that they are not there.
    pub is_here: bool,
}

const fn yes(name: &'static str, level: Level, usage: &'static str) -> Keyword {
    Keyword { name, level, usage, is_here: true }
}

/// Runs, but is not listed: HAProxy leaves it out too, or another entry names it.
const fn quiet(name: &'static str, level: Level) -> Keyword {
    yes(name, level, "")
}

const fn no(name: &'static str, level: Level) -> Keyword {
    Keyword { name, level, usage: "", is_here: false }
}

/// Every command of the 9.3 manual, and some of our own: `clear cache`, `show libs`, `show vrrp`.
pub const DOCUMENTED: &[Keyword] = &[
    yes("abort ssl ca-file", A, "abort ssl ca-file <cafile>              : abort a transaction for a CA file"),
    yes("abort ssl cert", A, "abort ssl cert <certfile>               : abort a transaction for a certificate file"),
    yes("abort ssl crl-file", A, "abort ssl crl-file <crlfile>            : abort a transaction for a CRL file"),
    yes("acme challenge_ready", A, "acme challenge_ready <cert> domain <dom> : say that the ACME challenge is ready"),
    yes("acme renew", A, "acme renew <certfile>                   : renew a certificate using the ACME protocol"),
    yes("acme status", A, "acme status                             : show status of certificates configured with ACME"),
    yes("add acl", A, "add acl [@<ver>] <acl> <pattern>        : add an acl entry"),
    no("add backend", A),
    yes("add map", A, "add map [@<ver>] <map> <key> <val>      : add a map entry (payload supported instead of key/val)"),
    yes("add server", A, "add server <bk>/<srv>                   : create a new server"),
    yes("add ssl ca-file", A, "add ssl ca-file <cafile> <payload>      : add a certificate into the CA file"),
    yes("add ssl crt-list", A, "add ssl crt-list <list> <cert> [opts]*  : add to crt-list file <list> a line <cert> or a payload"),
    no("add ssl ech", A),
    no("add ssl jwt", A),
    yes("clear acl", A, "clear acl [@<ver>] <acl>                : clear the contents of this acl"),
    yes("clear cache", A, "clear cache [<site>]                    : forget what the response caches hold, or that of one site"),
    yes("clear counters", O, "clear counters [all|server <bk>/<srv>]  : clear max statistics counters (or all, or one server's)"),
    quiet("clear counters all", A),
    quiet("clear counters server", A),
    yes("clear map", A, "clear map [@<ver>] <map>                : clear the contents of this map"),
    yes("clear table", O, "clear table <table> [<filter>]*         : remove an entry from a table (filter: data/key)"),
    yes("commit acl", A, "commit acl @<ver> <acl>                 : commit the ACL at this version"),
    yes("commit map", A, "commit map @<ver> <map>                 : commit the map at this version"),
    yes("commit ssl ca-file", A, "commit ssl ca-file <cafile>             : commit a CA file"),
    yes("commit ssl cert", A, "commit ssl cert <certfile>              : commit a certificate file"),
    yes("commit ssl crl-file", A, "commit ssl crl-file <crlfile>           : commit a CRL file"),
    no("debug counters", A),
    no("debug dev", A),
    yes("del acl", A, "del acl <acl> [<key>|#<ref>]            : delete acl entries matching <key>"),
    no("del backend", A),
    yes("del map", A, "del map <map> [<key>|#<ref>]            : delete map entries matching <key>"),
    yes("del server", A, "del server <bk>/<srv>                   : remove a server"),
    yes("del ssl ca-file", A, "del ssl ca-file <cafile>                : delete an unused CA file"),
    yes("del ssl cert", A, "del ssl cert <certfile>                 : delete an unused certificate file"),
    yes("del ssl crl-file", A, "del ssl crl-file <crlfile>              : delete an unused CRL file"),
    yes("del ssl crt-list", A, "del ssl crt-list <list> <cert[:line]>   : delete a line <cert> from crt-list file <list>"),
    no("del ssl ech", A),
    no("del ssl jwt", A),
    yes("disable agent", A, "disable agent                           : disable agent checks"),
    yes("disable dynamic-cookie", A, "disable dynamic-cookie backend <bk>     : disable dynamic cookies on a specific backend"),
    yes("disable frontend", A, "disable frontend <frontend>             : temporarily disable specific frontend"),
    yes("disable health", A, "disable health                          : disable health checks"),
    yes("disable server", A, "disable server (DEPRECATED)             : disable a server for maintenance (use 'set server' instead)"),
    no("dump ssl cert", A),
    yes("dump stats-file", U, "dump stats-file                         : dump stats for restore"),
    yes("echo", U, "echo <text>                             : print text to the output"),
    yes("enable agent", A, "enable agent                            : enable agent checks"),
    yes("enable dynamic-cookie", A, "enable dynamic-cookie backend <bk>      : enable dynamic cookies on a specific backend"),
    yes("enable frontend", A, "enable frontend <frontend>              : re-enable specific frontend"),
    yes("enable health", A, "enable health                           : enable health checks"),
    yes("enable server", A, "enable server  (DEPRECATED)             : enable a disabled server (use 'set server' instead)"),
    quiet("experimental-mode", A),
    quiet("expert-mode", A),
    yes("get acl", A, "get acl <acl> <value>                   : report the patterns matching a sample for an ACL"),
    yes("get map", A, "get map <map> <value>                   : report the keys and values matching a sample for a map"),
    yes("get var", O, "get var <name>                          : retrieve contents of a process-wide variable"),
    yes("get weight", U, "get weight <bk>/<srv>                   : report a server's current weight"),
    quiet("help", U),
    no("httpclient", A),
    no("kill", A),
    yes("new ssl ca-file", A, "new ssl ca-file <cafile>                : create a new CA file to be used in a crt-list"),
    yes("new ssl cert", A, "new ssl cert <certfile>                 : create a new certificate file to be used in a crt-list or a directory"),
    yes("new ssl crl-file", A, "new ssl crl-file <crlfile>               : create a new CRL file to be used in a crt-list"),
    yes("operator", O, "operator                                : lower the level of the current CLI session to operator"),
    yes("prepare acl", A, "prepare acl <acl>                       : prepare a new version for atomic ACL replacement"),
    yes("prepare map", A, "prepare map <map>                       : prepare a new version for atomic map replacement"),
    quiet("prompt", U),
    yes("publish backend", A, "publish backend <backend>               : mark backend as ready for traffic"),
    yes("purge all servers", A, "purge all servers <bk>                  : remove all servers from a backend"),
    no("purge backend", A),
    yes("purge server", A, "purge server <bk>/<srv>                 : remove on background a server"),
    quiet("quit", U),
    yes("set anon", A, "set anon {on [key]|off}                 : activate or leave the anonymized mode"),
    yes("set dynamic-cookie-key", A, "set dynamic-cookie-key backend <bk> <k> : change a backend secret key for dynamic cookies"),
    no("set http-hardening", A),
    yes("set map", A, "set map <map> [<key>|#<ref>] <value>    : modify a map entry"),
    yes("set maxconn frontend", A, "set maxconn frontend <frontend> <value> : change a frontend's maxconn setting"),
    yes("set maxconn global", A, "set maxconn global <value>              : change the per-process maxconn setting"),
    yes("set maxconn server", A, "set maxconn server <bk>/<srv>           : change a server's maxconn setting"),
    no("set profiling", A),
    yes("set rate-limit", A, "set rate-limit <setting> <value>        : change a rate limiting value"),
    yes("set server", A, "set server <bk>/<srv> [opts]            : change a server's state, weight, address, name or ssl"),
    yes("set severity-output", U, "set severity-output [none|number|string]: set presence of severity level in feedback information"),
    yes("set ssl ca-file", A, "set ssl ca-file <cafile> <payload>      : replace a CA file"),
    yes("set ssl cert", A, "set ssl cert <certfile> <payload>       : replace a certificate file"),
    yes("set ssl crl-file", A, "set ssl crl-file <crlfile> <payload>    : replace a CRL file"),
    no("set ssl ech", A),
    yes("set ssl ocsp-response", A, "set ssl ocsp-response <resp|payload>    : update a certificate's OCSP Response from a base64-encode DER"),
    no("set ssl tls-key", A),
    yes("set table", O, "set table <table> key <k> [data.* <v>]* : update or create a table entry's data"),
    yes("set timeout cli", U, "set timeout [cli] <delay>               : change a timeout setting"),
    yes("set var", O, "set var <name> fmt <text>               : set a process-wide variable"),
    yes("set weight", A, "set weight <bk>/<srv>  (DEPRECATED)     : change a server's weight (use 'set server' instead)"),
    yes("shutdown frontend", A, "shutdown frontend <frontend>            : stop a specific frontend"),
    yes("shutdown session", A, "shutdown session [id]                   : kill a specific session"),
    yes("shutdown sessions server", A, "shutdown sessions server <bk>/<srv>     : kill sessions on a server"),
    yes("show acl", A, "show acl [@<ver>] <acl>                 : report available acls or dump an acl's contents"),
    yes("show activity", O, "show activity [-1|0|thread_num]         : show per-thread activity stats"),
    yes("show anon", U, "show anon                               : display the current state of anonymized mode"),
    yes("show backend", U, "show backend                            : list backends in the current running config"),
    yes("show cache", A, "show cache                              : show cache status"),
    yes("show cli level", U, "show cli level                          : display the level of the current CLI session"),
    yes("show cli sockets", U, "show cli sockets                        : dump list of cli sockets"),
    no("show default-server", U),
    no("show defaults", U),
    no("show dev", A),
    yes("show env", O, "show env [var]                          : dump environment variables known to the process"),
    yes("show errors", O, "show errors [<px>] [request|response]   : report last request and/or response errors for each proxy"),
    yes("show events", U, "show events [-0hnrsw]* [<ring>]         : show the lines that the rings of the log keep"),
    no("show fd", O),
    yes("show filter", O, "show filter {classes|instances|instance}: display the filters of a proxy"),
    no("show http-hardening", U),
    yes("show info", U, "show info [desc|json|typed|float]*      : report information about the running process"),
    yes("show libs", O, "show libs                               : the packages that the program is built from"),
    yes("show map", A, "show map [@<ver>] [map]                 : report available maps or dump a map's contents"),
    yes("show peers", U, "show peers [dict|-] [section]           : dump some information about all the peers or this peers section"),
    no("show pools", U),
    no("show profiling", A),
    yes("show quic", O, "show quic [help|<format>] [<filter>]    : display quic connections status"),
    yes("show resolvers", U, "show resolvers [id]                     : dumps counters from all resolvers section and associated name servers"),
    yes("show schema json", U, "show schema json                        : report schema used for stats"),
    yes("show servers conn", U, "show servers conn [<backend>]           : dump server connections status (all or for a single backend)"),
    yes("show servers state", U, "show servers state [<backend>]          : dump volatile server information (all or for a single backend)"),
    yes("show sess", O, "show sess [help|<id>|all] [opts...]     : report the list of current streams or dump this exact stream"),
    yes("show ssl ca-file", O, "show ssl ca-file [<cafile>[:<index>]]   : display the SSL CA files, or the details of one, or of one certificate of it"),
    yes("show ssl cert", O, "show ssl cert [<certfile>]              : display the SSL certificates used in memory, or the details of a file"),
    yes("show ssl crl-file", O, "show ssl crl-file [<crlfile>[:<index>]] : display the SSL CRL files, or the details of one, or of one CRL of it"),
    yes("show ssl crt-list", A, "show ssl crt-list [-n] [<list>]         : show the list of crt-lists or the content of a crt-list file <list>"),
    no("show ssl ech", O),
    no("show ssl jwt", O),
    yes("show ssl ocsp-response", A, "show ssl ocsp-response [[text|base64] id]: display the IDs of the OCSP responses, or the details of one"),
    yes("show ssl ocsp-updates", U, "show ssl ocsp-updates                   : display the OCSP responses that will be updated automatically"),
    no("show ssl providers", U),
    yes("show ssl sni", O, "show ssl sni                            : display the list of SNI and their corresponding filename"),
    yes("show stat", U, "show stat [desc|json|no-maint|typed|up]*: report counters for each proxy and server"),
    yes("show startup-logs", U, "show startup-logs                       : report what was logged during the startup"),
    yes("show table", U, "show table [<table> [<filter>]*]        : report table usage stats or dump this table's contents (filter: data/key)"),
    no("show tasks", U),
    yes("show threads", U, "show threads                            : show how each thread is doing"),
    no("show tls-keys", A),
    yes("show trace", O, "show trace [<module>]                   : show live tracing state"),
    yes("show version", U, "show version                            : show version of the current process"),
    yes("show vrrp", U, "show vrrp [<section>]                   : the addresses that are shared with other machines"),
    yes("trace", O, "trace [<module>|0] [cmd [args...]]      : manage live tracing (empty to list, 0 to stop all)"),
    yes("unpublish backend", A, "unpublish backend <backend>             : remove backend for traffic processing"),
    yes("update ssl ocsp-response", A, "update ssl ocsp-response <certfile>     : send ocsp request and update stored ocsp response"),
    yes("user", U, "user                                    : lower the level of the current CLI session to user"),
    yes("wait", A, "wait {-h|[-u] <delay_ms>} cond [args...] : wait the specified delay or condition (-h to see list)"),
];

/// Looks up the longest documented command that is a word-prefix of `words`.
pub fn longest_match(words: &[&str]) -> Option<&'static Keyword> {
    let starts = |k: &&Keyword| {
        let mut given = words.iter();
        k.name.split(' ').all(|word| given.next() == Some(&word))
    };
    DOCUMENTED.iter().filter(starts).max_by_key(|k| k.name.split(' ').count())
}

/// The level needed for a documented command name, given as a string that may carry arguments
/// (`"set server agent-addr"` resolves to `set server`). `None` when no documented name prefixes it.
pub fn level_of(name: &str) -> Option<Level> {
    let words: Vec<&str> = name.split_whitespace().collect();
    longest_match(&words).map(|k| k.level)
}
