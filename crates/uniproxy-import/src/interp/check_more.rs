//! Health checks beyond the basic kind: http-check send/expect/disable-on-404, tcp-check steps,
//! redis-check, smtpchk and log-health-checks. The rules of a list keep their order in `rules`.

use super::check_list::{Item, Request, RuleKind};
use super::checks::Check;
use super::{Ctx, Proxy};
use crate::lexer::Word;
use uniproxy_config::model::{CheckKind, HttpBody, TcpStep, VarAction};

#[derive(Debug, Clone, Default)]
pub struct CheckExtra {
    /// The rules of the `http-check` and `tcp-check` lists, in the order they were written.
    pub rules: Vec<Item>,
    pub disable_on_404: Option<usize>,
    pub log_checks: Option<usize>,
    /// `http-check comment` and `tcp-check comment`: for the rules of one kind that follow.
    pub comment: Option<String>,
    /// `http-check send-state`.
    pub send_state: Option<usize>,
    /// `external-check command` and `path`.
    pub external: super::external::External,
}

pub(super) fn option(p: &mut Proxy, name: &str, rest: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    match name {
        "redis-check" => wire(p, CheckKind::Redis, rest, line, cx, "redis-check"),
        "smtpchk" => {
            let words: Vec<&str> = rest.iter().map(|w| w.text.as_str()).collect();
            match words.as_slice() {
                [] | ["HELO", "localhost"] => wire(p, CheckKind::Smtp, &[], line, cx, "smtpchk"),
                _ => cx.diags.error(line, "option smtpchk с аргументами не переносится: проверка UniProxy шлёт HELO localhost"),
            }
        }
        "external-check" => wire(p, super::external::kind(), rest, line, cx, "external-check"),
        "log-health-checks" => p.checks.log_checks = Some(line),
        _ => return false,
    }
    true
}

fn wire(p: &mut Proxy, kind: CheckKind, rest: &[Word], line: usize, cx: &mut Ctx<'_>, name: &str) {
    if !super::option::takes_checks(p, name, line, cx, false) {
        return;
    }
    if !rest.is_empty() {
        cx.diags.error(line, format!("option {name}: лишние аргументы не переносятся"));
        return;
    }
    p.check = Some(Check::Wire { kind, line });
}

/// `http-check send|expect|disable-on-404|connect|comment`.
pub(super) fn http_check(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(kw) = args.first().map(|w| w.text.as_str()) else {
        cx.diags.error(line, "http-check: нужна подкоманда");
        return;
    };
    match kw {
        "send" => http_send(p, &args[1..], line, cx),
        "expect" => {
            if let Some(rule) = super::check_expect::http(&args[1..], p.checks.comment.as_ref(), line, cx) {
                add(p, Item { line, http: true, kind: RuleKind::Expect(rule) }, cx);
            }
        }
        "disable-on-404" if args.len() == 1 => p.checks.disable_on_404 = Some(line),
        "send-state" if args.len() == 1 => p.checks.send_state = Some(line),
        "connect" => {
            let pending = p.checks.comment.take();
            if let Some(item) = super::check_connect::connect(&args[1..], true, pending, line, cx) {
                add(p, item, cx);
            }
        }
        "comment" => match &args[1..] {
            [text] => p.checks.comment = Some(text.text.clone()),
            _ => cx.diags.error(line, "http-check comment: нужна одна строка"),
        },
        other => cx.diags.error(line, format!("http-check {other}: не переносится")),
    }
}

/// Adds a rule to its list; what HAProxy refuses is told at the line of the rule.
fn add(p: &mut Proxy, item: Item, cx: &mut Ctx<'_>) {
    let line = item.line;
    if let Err(msg) = p.checks.add(item) {
        cx.diags.error(line, msg);
    }
}

fn http_send(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    // The comment before it is for it, unless it has its own.
    let mut req = Request { comment: p.checks.comment.take(), ..Request::default() };
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].text.as_str();
        match opt {
            "meth" | "uri" | "uri-lf" | "body" | "body-lf" | "ver" => {
                let Some(v) = args.get(i + 1) else {
                    cx.diags.error(line, format!("http-check send {opt}: нужно значение"));
                    return;
                };
                match opt {
                    "meth" => match super::checks::method(&v.text) {
                        Ok(method) => req.method = Some(method),
                        Err(why) => return cx.diags.error(line, format!("http-check send meth: {why}")),
                    },
                    "uri" => {
                        req.uri = Some(v.text.clone());
                        req.uri_fmt = None;
                    }
                    "uri-lf" => {
                        req.uri_fmt = Some(v.text.clone());
                        req.uri = None;
                    }
                    "body" => req.body = Some(HttpBody::Text(v.text.clone())),
                    "body-lf" => req.body = Some(HttpBody::Fmt(v.text.clone())),
                    _ => match http_version(&v.text) {
                        Some(ver) => req.version = Some(ver),
                        None => {
                            cx.diags.error(line, format!("http-check send ver {}: UniProxy шлёт HTTP/1.0 или HTTP/1.1", v.text));
                            return;
                        }
                    },
                }
                i += 2;
            }
            "comment" if args.get(i + 1).is_some() => {
                req.comment = Some(args[i + 1].text.clone());
                i += 2;
            }
            "hdr" => {
                let (Some(n), Some(v)) = (args.get(i + 1), args.get(i + 2)) else {
                    cx.diags.error(line, "http-check send hdr: нужны имя и значение");
                    return;
                };
                if !super::valid_header_name(&n.text.to_ascii_lowercase()) {
                    cx.diags.error(line, format!("http-check send hdr: имя заголовка \"{}\" недопустимо", n.text));
                    return;
                }
                if v.text.chars().any(char::is_control) {
                    cx.diags.error(line, format!("http-check send hdr {}: значение содержит управляющие символы", n.text));
                    return;
                }
                if n.text.eq_ignore_ascii_case("host") {
                    req.host = Some(v.text.clone());
                } else if super::errorpages::has_header(&req.headers, &n.text) {
                    cx.diags.error(line, format!("http-check send hdr {}: заголовок задан дважды, а у проверки UniProxy он один", n.text));
                    return;
                } else {
                    req.headers.push((n.text.clone(), v.text.clone()));
                }
                i += 3;
            }
            other => {
                cx.diags.error(line, format!("http-check send: параметр \"{other}\" не переносится"));
                return;
            }
        }
    }
    // The check of this proxy is HTTP from its first send, with the method and URI it names.
    let (prev_method, prev_uri) = match &p.check {
        Some(Check::Http { method, uri, .. }) => (method.clone(), uri.clone()),
        _ => (None, None),
    };
    let check = Check::Http { method: req.method.clone().or(prev_method), uri: req.uri.clone().or(prev_uri), line };
    add(p, Item { line, http: true, kind: RuleKind::Send { req, implicit: false } }, cx);
    p.check = Some(check);
}

pub(super) fn tcp_check(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(kw) = args.first().map(|w| w.text.as_str()) else {
        cx.diags.error(line, "tcp-check: нужна подкоманда");
        return;
    };
    let rest = &args[1..];
    let tcp = |s: TcpStep| RuleKind::Tcp(s);
    let mut rest = rest;
    if matches!(kw, "send" | "send-binary" | "send-lf" | "send-binary-lf") {
        let before = p.checks.comment.take();
        let own = match rest {
            [data, word, text] if word.is("comment") => {
                rest = std::slice::from_ref(data);
                Some(text.text.clone())
            }
            _ => None,
        };
        if let Some(text) = own.or(before) {
            add(p, Item { line, http: false, kind: tcp(TcpStep::Comment(text)) }, cx);
        }
    }
    match (kw, rest) {
        ("send-lf", [fmt]) => add(p, Item { line, http: false, kind: tcp(TcpStep::SendFmt(fmt.text.clone())) }, cx),
        ("send-binary-lf", [fmt]) => add(p, Item { line, http: false, kind: tcp(TcpStep::SendBinaryFmt(fmt.text.clone())) }, cx),
        ("connect", _) => {
            let pending = p.checks.comment.take();
            if let Some(item) = super::check_connect::connect(rest, false, pending, line, cx) {
                if p.check.is_none() {
                    p.check = Some(Check::Tcp { line });
                }
                add(p, item, cx);
            }
        }
        ("send", [data]) => add(p, Item { line, http: false, kind: tcp(TcpStep::Send(data.text.as_bytes().to_vec())) }, cx),
        ("send-binary", [hex]) => match unhex(&hex.text) {
            Some(bytes) => add(p, Item { line, http: false, kind: tcp(TcpStep::Send(bytes)) }, cx),
            None => cx.diags.error(line, "tcp-check send-binary: ожидалась hex-строка с парами цифр"),
        },
        ("expect", _) => {
            if let Some(s) = super::check_expect::tcp(rest, p.checks.comment.as_ref(), line, cx) {
                add(p, Item { line, http: false, kind: tcp(s) }, cx);
            }
        }
        ("comment", [text]) => p.checks.comment = Some(text.text.clone()),
        ("comment", _) => cx.diags.error(line, "tcp-check comment: нужна одна строка"),
        (other, _) => cx.diags.error(line, format!("tcp-check {other}: скрипты проверки не переносятся")),
    }
}

/// `set-var` of a list: a rule of either list, in its place.
pub(super) fn var(p: &mut Proxy, action: VarAction, line: usize, http: bool, cx: &mut Ctx<'_>) {
    add(p, Item { line, http, kind: RuleKind::Var(action) }, cx);
}

/// An HTTP version of a check's request line: UniProxy sends HTTP/1.0 or HTTP/1.1.
pub(super) fn http_version(v: &str) -> Option<String> {
    matches!(v, "HTTP/1.0" | "HTTP/1.1").then(|| v.to_string())
}

pub(super) fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}
