//! Health checks beyond the basic kind: http-check send/expect/disable-on-404, tcp-check steps,
//! redis-check, smtpchk and log-health-checks.

use super::checks::Check;
use super::{Ctx, Proxy};
use crate::lexer::Word;
use uniproxy_config::model::{CheckKind, HttpRule, TcpStep};

#[derive(Debug, Clone, Default)]
pub struct CheckExtra {
    pub tcp_steps: Vec<(TcpStep, usize)>,
    pub expect: Vec<(HttpRule, usize)>,
    pub headers: Vec<(String, String, usize)>,
    pub host: Option<(String, usize)>,
    pub disable_on_404: Option<usize>,
    pub log_checks: Option<usize>,
    /// `http-check comment` and `tcp-check comment`: for the rules of one kind that follow.
    pub comment: Option<String>,
    /// `http-check set-var` and `set-var-fmt`, `unset-var`: before the request, in order.
    pub vars: Vec<(uniproxy_config::model::VarAction, usize)>,
    /// The line of the first `http-check send`: the request is written there.
    pub sent: Option<usize>,
    /// `http-check send uri-lf` (the path as a format), and `body` / `body-lf` of the request.
    pub uri_fmt: Option<(String, usize)>,
    pub body: Option<(uniproxy_config::model::HttpBody, usize)>,
    /// `http-check send-state`.
    pub send_state: Option<usize>,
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
        "log-health-checks" => p.checks.log_checks = Some(line),
        _ => return false,
    }
    true
}

fn wire(p: &mut Proxy, kind: CheckKind, rest: &[Word], line: usize, cx: &mut Ctx<'_>, name: &str) {
    if !p.is_backend() {
        cx.diags.error(line, format!("option {name} не допускается в секции frontend: проверки задаются в backend"));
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
                p.checks.expect.push((rule, line));
            }
        }
        "disable-on-404" if args.len() == 1 => p.checks.disable_on_404 = Some(line),
        "send-state" if args.len() == 1 => p.checks.send_state = Some(line),
        "connect" => {
            p.checks.comment = None;
            if args.len() > 1 {
                cx.diags.error(line, "http-check connect с параметрами (ssl, port, addr) не переносится");
            }
        }
        "comment" => match &args[1..] {
            [text] => p.checks.comment = Some(text.text.clone()),
            _ => cx.diags.error(line, "http-check comment: нужна одна строка"),
        },
        other => cx.diags.error(line, format!("http-check {other}: не переносится")),
    }
}

fn http_send(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    // A comment before it was for it, and we say nothing of a request that was not sent.
    p.checks.comment = None;
    let mut method = None;
    let mut uri = None;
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
                    "meth" => method = Some(v.text.clone()),
                    "uri" => uri = Some(v.text.clone()),
                    "uri-lf" => p.checks.uri_fmt = Some((v.text.clone(), line)),
                    "body" => p.checks.body = Some((uniproxy_config::model::HttpBody::Text(v.text.clone()), line)),
                    "body-lf" => p.checks.body = Some((uniproxy_config::model::HttpBody::Fmt(v.text.clone()), line)),
                    _ => cx.diags.warn(line, "http-check send ver: версия HTTP в проверке не переносится"),
                }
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
                if n.text.eq_ignore_ascii_case("host") {
                    p.checks.host = Some((v.text.clone(), line));
                } else {
                    p.checks.headers.push((n.text.clone(), v.text.clone(), line));
                }
                i += 3;
            }
            other => {
                cx.diags.error(line, format!("http-check send: параметр \"{other}\" не переносится"));
                return;
            }
        }
    }
    p.checks.sent.get_or_insert(line);
    let (prev_method, prev_uri) = match &p.check {
        Some(Check::Http { method, uri, .. }) => (method.clone(), uri.clone()),
        _ => (None, None),
    };
    p.check = Some(Check::Http { method: method.or(prev_method), uri: uri.or(prev_uri), line });
}

pub(super) fn tcp_check(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(kw) = args.first().map(|w| w.text.as_str()) else {
        cx.diags.error(line, "tcp-check: нужна подкоманда");
        return;
    };
    let rest = &args[1..];
    if matches!(kw, "connect" | "send" | "send-binary" | "send-lf" | "send-binary-lf") {
        p.checks.comment = None;
    }
    match (kw, rest) {
        ("send-lf", [fmt]) => p.checks.tcp_steps.push((TcpStep::SendFmt(fmt.text.clone()), line)),
        ("send-binary-lf", [fmt]) => p.checks.tcp_steps.push((TcpStep::SendBinaryFmt(fmt.text.clone()), line)),
        ("connect", []) => {
            if !p.checks.tcp_steps.is_empty() {
                cx.diags.error(line, "tcp-check connect после других шагов не переносится");
            } else if p.check.is_none() {
                p.check = Some(Check::Tcp { line });
            }
        }
        ("connect", _) => cx.diags.error(line, "tcp-check connect с параметрами (ssl, port) не переносится"),
        ("send", [data]) => p.checks.tcp_steps.push((TcpStep::Send(data.text.as_bytes().to_vec()), line)),
        ("send-binary", [hex]) => match unhex(&hex.text) {
            Some(bytes) => p.checks.tcp_steps.push((TcpStep::Send(bytes), line)),
            None => cx.diags.error(line, "tcp-check send-binary: ожидалась hex-строка с парами цифр"),
        },
        ("expect", _) => {
            if let Some(step) = super::check_expect::tcp(rest, p.checks.comment.as_ref(), line, cx) {
                p.checks.tcp_steps.push((step, line));
            }
        }
        ("comment", [text]) => p.checks.comment = Some(text.text.clone()),
        ("comment", _) => cx.diags.error(line, "tcp-check comment: нужна одна строка"),
        (other, _) => cx.diags.error(line, format!("tcp-check {other}: скрипты проверки не переносятся")),
    }
}

pub(super) fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}
