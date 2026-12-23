//! Health checks beyond the basic kind: http-check send/expect/disable-on-404, tcp-check steps,
//! redis-check, smtpchk and log-health-checks.
//! `smtpchk`, `log-health-checks`.

use super::checks::Check;
use super::{Ctx, Proxy};
use crate::lexer::Word;
use uniproxy_config::model::{CheckKind, HttpRule, HttpTest, TcpExpect, TcpStep};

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
            if let Some(mut rule) = expect_rule(&args[1..], line, cx) {
                rule.comment = rule.comment.or_else(|| p.checks.comment.clone());
                p.checks.expect.push((rule, line));
            }
        }
        "disable-on-404" if args.len() == 1 => p.checks.disable_on_404 = Some(line),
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
            "meth" | "uri" | "ver" => {
                let Some(v) = args.get(i + 1) else {
                    cx.diags.error(line, format!("http-check send {opt}: нужно значение"));
                    return;
                };
                match opt {
                    "meth" => method = Some(v.text.clone()),
                    "uri" => uri = Some(v.text.clone()),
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
    let (prev_method, prev_uri) = match &p.check {
        Some(Check::Http { method, uri, .. }) => (method.clone(), uri.clone()),
        _ => (None, None),
    };
    p.check = Some(Check::Http { method: method.or(prev_method), uri: uri.or(prev_uri), line });
}

/// Splits a trailing `comment <msg>` off the words of an expect rule.
fn split_comment(args: &[Word]) -> (&[Word], Option<String>) {
    match args {
        [rest @ .., c, msg] if c.text == "comment" => (rest, Some(msg.text.clone())),
        _ => (args, None),
    }
}

fn expect_rule(args: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<HttpRule> {
    let (args, comment) = split_comment(args);
    let (negate, args) = match args.first() {
        Some(w) if w.text == "!" => (true, &args[1..]),
        _ => (false, args),
    };
    let Some(kind) = args.first().map(|w| w.text.as_str()) else {
        cx.diags.error(line, "http-check expect: нужен критерий");
        return None;
    };
    let test = match (kind, &args[1..]) {
        ("status", [codes]) => HttpTest::Status(status_ranges(&codes.text, line, cx)?),
        ("rstatus", [re]) => HttpTest::RStatus(re.text.clone()),
        ("string", [s]) => HttpTest::String(s.text.as_bytes().to_vec()),
        ("rstring", [re]) => HttpTest::RString(re.text.clone()),
        ("header", [name]) => HttpTest::Header { name: name.text.to_ascii_lowercase(), value: None },
        ("header", [name, v, val]) if v.text == "value" => {
            HttpTest::Header { name: name.text.to_ascii_lowercase(), value: Some(val.text.clone()) }
        }
        ("status" | "rstatus" | "string" | "rstring" | "header", rest) if rest.iter().any(|w| w.text == "min-recv") => {
            cx.diags.error(line, "http-check expect min-recv не переносится");
            return None;
        }
        _ => {
            cx.diags.error(line, format!("http-check expect {kind}: не переносится в этой форме"));
            return None;
        }
    };
    Some(HttpRule { negate, test, comment })
}

fn status_ranges(text: &str, line: usize, cx: &mut Ctx<'_>) -> Option<Vec<(u16, u16)>> {
    let mut out = Vec::new();
    for part in text.split(',') {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (a, b),
            None => (part, part),
        };
        match (a.parse::<u16>(), b.parse::<u16>()) {
            (Ok(lo), Ok(hi)) if (100..=599).contains(&lo) && lo <= hi && hi <= 599 => out.push((lo, hi)),
            _ => {
                cx.diags.error(line, format!("http-check expect status: код \"{part}\" не разобран"));
                return None;
            }
        }
    }
    Some(out)
}

pub(super) fn tcp_check(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(kw) = args.first().map(|w| w.text.as_str()) else {
        cx.diags.error(line, "tcp-check: нужна подкоманда");
        return;
    };
    let rest = &args[1..];
    if matches!(kw, "connect" | "send" | "send-binary") {
        p.checks.comment = None;
    }
    match (kw, rest) {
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
        ("expect", [mode, pattern, tail @ ..]) => {
            if let Some((comment, step)) = expect_step(mode, pattern, tail, line, cx) {
                let comment = comment.or_else(|| p.checks.comment.clone());
                p.checks.tcp_steps.push((TcpStep::Expect(step, comment), line));
            }
        }
        ("comment", [text]) => p.checks.comment = Some(text.text.clone()),
        ("comment", _) => cx.diags.error(line, "tcp-check comment: нужна одна строка"),
        (other, _) => cx.diags.error(line, format!("tcp-check {other}: скрипты проверки не переносятся")),
    }
}

/// `expect MODE PATTERN [comment MSG]`: the comment (if any) and the expect.
fn expect_step(mode: &Word, pattern: &Word, tail: &[Word], line: usize, cx: &mut Ctx<'_>) -> Option<(Option<String>, TcpExpect)> {
    let comment = match tail {
        [] => None,
        [c, msg] if c.text == "comment" => Some(msg.text.clone()),
        _ => {
            cx.diags.error(line, "tcp-check expect: дополнительные условия (min-recv, ok-status и др.) не переносятся");
            return None;
        }
    };
    let expect = match mode.text.as_str() {
        "string" => TcpExpect::String(pattern.text.as_bytes().to_vec()),
        "rstring" => TcpExpect::RString(pattern.text.clone()),
        "binary" => match unhex(&pattern.text) {
            Some(b) => TcpExpect::Binary(b),
            None => {
                cx.diags.error(line, "tcp-check expect binary: ожидалась hex-строка");
                return None;
            }
        },
        other => {
            cx.diags.error(line, format!("tcp-check expect {other}: не переносится"));
            return None;
        }
    };
    Some((comment, expect))
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}
