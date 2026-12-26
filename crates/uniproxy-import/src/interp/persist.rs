//! Persistence and retries: cookie, persist, force/ignore-persist, use-server, retry-on,
//! redispatch, allbackups, prefer-last-server and fullconn.

use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;
use uniproxy_config::model::{CookiePersist, RetryOn};

/// `if ...` or `unless ...`, as it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    pub text: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseServer {
    pub server: String,
    pub cond: Option<Condition>,
    pub line: usize,
}

#[derive(Debug, Clone, Default)]
pub struct PersistOpts {
    pub cookie: Option<(CookiePersist, usize)>,
    pub cookie_dynamic: Option<usize>,
    pub cookie_key: Option<(String, usize)>,
    pub persist: Option<usize>,
    /// `persist rdp-cookie[(name)]`: the name of the RDP cookie (TCP only).
    pub rdp_cookie: Option<(String, usize)>,
    pub force: Vec<Condition>,
    pub ignore: Vec<Condition>,
    pub be_unpublished: Option<usize>,
    /// Of a frontend: which requests get to a backend that is not published.
    pub force_be_switch: Vec<Condition>,
    pub use_server: Vec<UseServer>,
    pub retry_on: Option<(RetryOn, usize)>,
    pub redispatch: Option<(Option<i32>, usize)>,
    pub allbackups: Option<usize>,
    /// `option abortonclose`, or `no option abortonclose`. `None`: the mode decides.
    pub abort_on_close: Option<bool>,
    /// `option independent-streams`: of the clients in a frontend, of the servers in a backend.
    pub independent: bool,
    pub prefer_last: Option<usize>,
    pub fullconn: Option<(u64, usize)>,
    /// `max-keep-alive-queue`: `None` in the file for -1 (no limit), with its line.
    pub max_ka_queue: Option<(Option<u32>, usize)>,
    /// `option checkcache`.
    pub checkcache: Option<usize>,
    /// `load-server-state-from-file global|local|none`, with its line.
    pub load_state: Option<(String, usize)>,
    /// `server-state-file-name <file>` or `use-backend-name`, with its line.
    pub state_file: Option<(String, usize)>,
}

impl PersistOpts {
    pub fn conditions(&self) -> impl Iterator<Item = &Condition> {
        let of_servers = self.use_server.iter().filter_map(|u| u.cond.as_ref());
        self.force.iter().chain(&self.ignore).chain(of_servers)
    }
}

/// The condition that begins with word `from` of the directive.
pub(super) fn condition(d: &Directive, from: usize, cx: &mut Ctx<'_>) -> Option<Condition> {
    if !d.words.get(from).is_some_and(|w| w.is("if") || w.is("unless")) || d.words.len() < from + 2 {
        cx.diags.error(d.line, format!("{}: нужно условие `if ...` или `unless ...`", d.words[0].text));
        return None;
    }
    Some(Condition { text: d.tail(from).to_string(), line: d.line })
}

/// `force-persist`, `ignore-persist` and `force-be-switch`: a list of conditions.
pub(super) fn one_more(list: &mut Vec<Condition>, d: &Directive, cx: &mut Ctx<'_>) {
    list.extend(condition(d, 1, cx));
}

/// `use-server NAME [if|unless ...]`.
pub(super) fn use_server(p: &mut Proxy, d: &Directive, cx: &mut Ctx<'_>) {
    let Some(name) = d.words.get(1) else {
        cx.diags.error(d.line, "use-server: нужно имя сервера");
        return;
    };
    let cond = match d.words.len() {
        2 => None,
        _ => match condition(d, 2, cx) {
            Some(c) => Some(c),
            None => return,
        },
    };
    p.persist.use_server.push(UseServer { server: name.text.clone(), cond, line: d.line });
}

pub(super) fn retry_on(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let mut r = RetryOn {
        conn_failure: false,
        empty_response: false,
        safe_empty_response: false,
        junk_response: false,
        response_timeout: false,
        zero_rtt_rejected: false,
        statuses: Vec::new(),
    };
    if args.is_empty() {
        cx.diags.error(line, "retry-on: нужен хотя бы один ключ");
        return;
    }
    for w in args {
        if !retry_word(&mut r, &w.text, line, cx) {
            return;
        }
    }
    p.persist.retry_on = Some((r, line));
}

fn retry_word(r: &mut RetryOn, word: &str, line: usize, cx: &mut Ctx<'_>) -> bool {
    match word {
        "none" => {}
        "conn-failure" => r.conn_failure = true,
        "empty-response" => r.empty_response = true,
        "response-timeout" => r.response_timeout = true,
        "junk-response" | "0rtt-rejected" => {
            cx.diags.warn(line, format!("retry-on {word} принимается, но UniProxy такой отказ не повторяет"));
            if word == "junk-response" {
                r.junk_response = true;
            } else {
                r.zero_rtt_rejected = true;
            }
        }
        "all-retryable-errors" => {
            r.conn_failure = true;
            r.empty_response = true;
            r.junk_response = true;
            r.response_timeout = true;
        }
        code => match code.parse::<u16>() {
            Ok(c) if RETRY_STATUSES.contains(&c) => {
                if !r.statuses.contains(&c) {
                    r.statuses.push(c);
                }
            }
            _ => {
                cx.diags.error(line, format!("retry-on: \"{word}\" не переносится: нет такого ключа или кода"));
                return false;
            }
        },
    }
    true
}

const RETRY_STATUSES: [u16; 11] = [401, 403, 404, 408, 425, 429, 500, 501, 502, 503, 504];

/// `max-keep-alive-queue N`: -1 is no limit.
pub(super) fn max_keep_alive_queue(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [n] => match n.text.parse::<i64>() {
            Ok(-1) => p.persist.max_ka_queue = Some((None, line)),
            Ok(v) if (0..=i64::from(u32::MAX)).contains(&v) => p.persist.max_ka_queue = Some((Some(v as u32), line)),
            _ => cx.diags.error(line, format!("max-keep-alive-queue: \"{}\" — нужно -1 или число от 0", n.text)),
        },
        _ => cx.diags.error(line, "max-keep-alive-queue принимает ровно одно значение"),
    }
}

/// `fullconn N`.
pub(super) fn fullconn(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [n] => match uniproxy_config::value::parse_max_connections(&n.text) {
            Ok(v) => p.persist.fullconn = Some((u64::from(v), line)),
            Err(e) => cx.diags.error(line, format!("fullconn: {}", e.message)),
        },
        _ => cx.diags.error(line, "fullconn принимает ровно одно число"),
    }
}

/// `persist rdp-cookie` or `persist rdp-cookie(<name>)`.
pub(super) fn persist_rdp(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let name = match args {
        [w] if w.text == "rdp-cookie" => "msts".to_string(),
        [w] => match w.text.strip_prefix("rdp-cookie(").and_then(|t| t.strip_suffix(')')) {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => return cx.diags.error(line, format!("persist: ожидалось rdp-cookie или rdp-cookie(<имя>), а не \"{}\"", w.text)),
        },
        _ => return cx.diags.error(line, "persist: ожидалось rdp-cookie или rdp-cookie(<имя>)"),
    };
    p.persist.rdp_cookie = Some((name, line));
}

pub(super) fn option(p: &mut Proxy, name: &str, rest: &[Word], line: usize, cx: &mut Ctx<'_>, negated: bool) -> bool {
    match name {
        "persist" => p.persist.persist = (!negated).then_some(line),
        "allbackups" => p.persist.allbackups = (!negated).then_some(line),
        "abortonclose" => p.persist.abort_on_close = Some(!negated),
        "independent-streams" => p.persist.independent = !negated,
        // It is always so here: a connection ends with an answer that says it.
        "idle-close-on-response" => {}
        "prefer-last-server" => p.persist.prefer_last = (!negated).then_some(line),
        "checkcache" => p.persist.checkcache = (!negated).then_some(line),
        "redispatch" => redispatch(p, rest, line, cx, negated),
        _ => return false,
    }
    true
}

fn redispatch(p: &mut Proxy, rest: &[Word], line: usize, cx: &mut Ctx<'_>, negated: bool) {
    if negated {
        p.persist.redispatch = Some((None, line));
        return;
    }
    let value = match rest {
        [] => Some(-1),
        [n] => match n.text.parse::<i32>() {
            Ok(v) => Some(v),
            Err(_) => {
                cx.diags.error(line, format!("option redispatch: интервал \"{}\" не число", n.text));
                None
            }
        },
        _ => {
            cx.diags.error(line, "option redispatch принимает не больше одного аргумента");
            None
        }
    };
    if let Some(v) = value {
        p.persist.redispatch = Some((if v == 0 { None } else { Some(v) }, line));
    }
}
