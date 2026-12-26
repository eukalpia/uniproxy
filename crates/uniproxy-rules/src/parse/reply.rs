//! Actions that answer the request or end the connection: `deny`, `return`, `tarpit`, `auth`,
//! `redirect`, `silent-drop`, and `set-status`.

use uniproxy_acl::cond::{ParseError, Word};
use crate::logfmt::LogFmt;
use super::flow::optional_no_warn;
use crate::rule::{Action, Cookie, ErrorPage, Payload, Phase, Redirect, RedirectKind, ReplyKind, ReplySpec};
use super::{Cx, PResult, perr};
use super::words::{has_ctl, value};

/// `silent-drop [rst-ttl <ttl>] [no-warn]` (configuration.txt 4.4).
pub(super) fn silent_drop(cx: &Cx) -> PResult<Action> {
    let mut rst_ttl = None;
    let mut next = 0;
    if cx.args.first().is_some_and(|w| w.text == "rst-ttl") {
        let Some(v) = cx.args.get(1) else {
            return perr(cx.end, "'rst-ttl' needs a <ttl> value");
        };
        let ttl = v
            .text
            .parse::<u8>()
            .ok()
            .filter(|t| *t >= 1)
            .ok_or_else(|| ParseError {
                pos: v.pos,
                message: "rst-ttl must be 1 to 255".into(),
            })?;
        rst_ttl = Some(ttl);
        next = 2;
    }
    optional_no_warn(cx, next)?;
    Ok(Action::SilentDrop { rst_ttl })
}

pub(super) fn auth(cx: &Cx) -> PResult<Action> {
    let mut realm = String::new();
    let mut i = 0;
    while i < cx.args.len() {
        let w = &cx.args[i];
        match w.text.as_str() {
            "realm" => {
                i += 1;
                realm = value(cx, cx.args, i, "<realm>")?.text.clone();
            }
            "no-warn" => cx.no_warn.set(true),
            _ => return perr(w.pos, format!("unexpected argument '{}'", w.text)),
        }
        i += 1;
    }
    Ok(Action::Auth { realm })
}

/// `deny`, `return` and `tarpit` share one argument syntax (configuration.txt 4.4 `return`).
pub(super) fn reply(cx: &Cx, kind: ReplyKind) -> PResult<Action> {
    let args = cx.args;
    let mut status: Option<u16> = None;
    let mut content_type: Option<(String, usize)> = None;
    let mut payload: Option<(Payload, usize, &'static str)> = None;
    let mut headers: Vec<(String, LogFmt)> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        match w.text.as_str() {
            "status" => {
                i += 1;
                status = Some(status_code(value(cx, args, i, "<code>")?)?);
            }
            "deny_status" if kind != ReplyKind::Return => {
                i += 1;
                status = Some(status_code(value(cx, args, i, "<code>")?)?);
            }
            "content-type" => {
                i += 1;
                let t = value(cx, args, i, "<type>")?;
                if has_ctl(&t.text) {
                    return perr(t.pos, "content-type contains control characters");
                }
                content_type = Some((t.text.clone(), t.pos));
            }
            "default-errorfiles" => set_payload(
                &mut payload,
                Payload::Error(ErrorPage::Default),
                w,
                "default-errorfiles",
            )?,
            "errorfile" => {
                i += 1;
                let p = value(cx, args, i, "<file>")?;
                set_payload(
                    &mut payload,
                    Payload::Error(ErrorPage::File(p.text.clone())),
                    w,
                    "errorfile",
                )?;
            }
            "errorfiles" => {
                i += 1;
                let n = value(cx, args, i, "<name>")?;
                set_payload(
                    &mut payload,
                    Payload::Error(ErrorPage::Named(n.text.clone())),
                    w,
                    "errorfiles",
                )?;
            }
            "file" => {
                i += 1;
                let p = value(cx, args, i, "<file>")?;
                let bytes = read_regular_file(&p.text, p.pos, cx.acls)?;
                set_payload(&mut payload, Payload::Raw(bytes), w, "file")?;
            }
            "lf-file" => {
                i += 1;
                let p = value(cx, args, i, "<file>")?;
                let bytes = read_regular_file(&p.text, p.pos, cx.acls)?;
                let text = String::from_utf8(bytes).map_err(|_| ParseError {
                    pos: p.pos,
                    message: format!("'{}' is not UTF-8", p.text),
                })?;
                let fmt = LogFmt::compile_rule(&text, cx.acls, false).map_err(|e| ParseError {
                    pos: p.pos,
                    message: e.message,
                })?;
                cx.effects.borrow_mut().note(cx.phase, p.pos, |f| fmt.effects(f))?;
                cx.note_fmt(&fmt);
                set_payload(&mut payload, Payload::Fmt(fmt), w, "lf-file")?;
            }
            "string" => {
                i += 1;
                let s = value(cx, args, i, "<str>")?;
                set_payload(
                    &mut payload,
                    Payload::Raw(s.text.as_bytes().to_vec()),
                    w,
                    "string",
                )?;
            }
            "lf-string" => {
                i += 1;
                let s = value(cx, args, i, "<fmt>")?;
                let fmt = cx.fmt(s, false)?;
                set_payload(&mut payload, Payload::Fmt(fmt), w, "lf-string")?;
            }
            "hdr" => {
                i += 1;
                let n = value(cx, args, i, "<name>")?;
                let name = cx.token(n)?;
                i += 1;
                let f = value(cx, args, i, "<fmt>")?;
                headers.push((name, cx.fmt(f, false)?));
            }
            "no-warn" => cx.no_warn.set(true),
            _ => return perr(w.pos, format!("unexpected argument '{}'", w.text)),
        }
        i += 1;
    }

    let phase = cx.phase;
    let status = status.unwrap_or(match kind {
        ReplyKind::Return => 200,
        ReplyKind::Deny if phase == Phase::Request => 403,
        ReplyKind::Deny => 502,
        ReplyKind::Tarpit => 500,
    });
    let (payload, content_type) = match payload {
        Some((p @ (Payload::Raw(_) | Payload::Fmt(_)), pos, kw)) => {
            let ct = match content_type {
                Some((t, _)) => t,
                None => return perr(pos, format!("'{kw}' needs a 'content-type'")),
            };
            (p, Some(ct))
        }
        Some((p, _, _)) => (p, None),
        None => match kind {
            ReplyKind::Return => (Payload::None, None),
            ReplyKind::Deny | ReplyKind::Tarpit => (Payload::Error(ErrorPage::Default), None),
        },
    };
    Ok(Action::Reply(ReplySpec {
        kind,
        status,
        content_type,
        payload,
        headers,
    }))
}

/// Maximum bytes read for a `return file` / `return lf-file` payload.
const MAX_REPLY_FILE: u64 = 16 * 1024 * 1024;

/// A relative name begins where that of a map does, in the directory of the configuration. What is not
/// there is looked for where the process was started.
fn read_regular_file(path: &str, pos: usize, acls: &uniproxy_acl::cond::AclSet) -> PResult<Vec<u8>> {
    use std::io::Read as _;
    if !acls.file_reads_allowed() {
        return perr(pos, format!("reading '{path}' from disk is not allowed here"));
    }
    let unreadable = |e: std::io::Error| ParseError {
        pos,
        message: format!("cannot read '{path}': {e}"),
    };
    let near = acls.base_dir().map(|dir| dir.join(path)).filter(|near| near.exists());
    let place = near.unwrap_or_else(|| path.into());
    if !std::fs::metadata(&place).map_err(unreadable)?.is_file() {
        return perr(pos, format!("'{path}' is not a regular file"));
    }
    let file = std::fs::File::open(&place).map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return perr(pos, format!("'{path}' is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_REPLY_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() as u64 > MAX_REPLY_FILE {
        return perr(pos, format!("'{path}' is larger than {MAX_REPLY_FILE} bytes"));
    }
    Ok(bytes)
}

fn set_payload(
    slot: &mut Option<(Payload, usize, &'static str)>,
    p: Payload,
    w: &Word,
    kw: &'static str,
) -> PResult<()> {
    if slot.is_some() {
        return perr(
            w.pos,
            "only one payload argument (string, file, errorfile...) is allowed",
        );
    }
    *slot = Some((p, w.pos, kw));
    Ok(())
}

fn status_code(w: &Word) -> PResult<u16> {
    let code: u16 = w.text.parse().map_err(|_| ParseError {
        pos: w.pos,
        message: "status code must be a number".into(),
    })?;
    if !(200..=599).contains(&code) {
        return perr(w.pos, "status code must be between 200 and 599");
    }
    Ok(code)
}

pub(super) fn redirect(cx: &Cx) -> PResult<Action> {
    let kind_w = cx.arg(0, "<type>")?;
    let kind = match kind_w.text.as_str() {
        "location" => RedirectKind::Location,
        "prefix" => RedirectKind::Prefix,
        "scheme" => RedirectKind::Scheme,
        other => return perr(kind_w.pos, format!("unknown redirect type '{other}'")),
    };
    if cx.phase == Phase::Response && kind != RedirectKind::Location {
        return perr(
            kind_w.pos,
            "only 'redirect location' is allowed in http-response rules",
        );
    }
    let target_w = cx.arg(1, "<fmt>")?;
    let target = cx.fmt(target_w, false)?;
    let mut r = Redirect {
        kind,
        target,
        code: 302,
        drop_query: false,
        append_slash: false,
        keep_query: false,
        ignore_empty: false,
        cookies: Vec::new(),
    };
    let args = cx.args;
    let mut i = 2;
    while i < args.len() {
        let w = &args[i];
        match w.text.as_str() {
            "code" => {
                i += 1;
                let c = value(cx, args, i, "<code>")?;
                r.code = match c.text.as_str() {
                    "301" | "302" | "303" | "307" | "308" => c.text.parse().unwrap_or(302),
                    _ => {
                        return perr(
                            c.pos,
                            "redirect code must be one of 301, 302, 303, 307, 308",
                        );
                    }
                };
            }
            "drop-query" => r.drop_query = true,
            "append-slash" => r.append_slash = true,
            "keep-query" => r.keep_query = true,
            "ignore-empty" => r.ignore_empty = true,
            "set-cookie" => {
                i += 1;
                let c = value(cx, args, i, "<NAME[=value]>")?;
                r.cookies.push(Cookie::Raw(cookie_text(c)?));
            }
            "clear-cookie" => {
                i += 1;
                let c = value(cx, args, i, "<NAME[=]>")?;
                r.cookies.push(Cookie::Clear(cookie_text(c)?));
            }
            "set-cookie-fmt" => {
                i += 1;
                let c = value(cx, args, i, "<fmt>")?;
                r.cookies.push(Cookie::Fmt(cx.fmt(c, false)?));
            }
            _ => return perr(w.pos, format!("unexpected argument '{}'", w.text)),
        }
        i += 1;
    }
    Ok(Action::Redirect(r))
}

fn cookie_text(w: &Word) -> PResult<Vec<u8>> {
    if has_ctl(&w.text) {
        return perr(w.pos, "cookie contains control characters");
    }
    if w.text.split('=').next().unwrap_or("").is_empty() {
        return perr(w.pos, "empty cookie name");
    }
    Ok(w.text.as_bytes().to_vec())
}

pub(super) fn status(cx: &Cx) -> PResult<Action> {
    let w = cx.arg(0, "<status>")?;
    let code: u16 = w.text.parse().map_err(|_| ParseError {
        pos: w.pos,
        message: "status code must be a number".into(),
    })?;
    if !(100..=999).contains(&code) {
        return perr(w.pos, "status code must be between 100 and 999");
    }
    let mut reason = None;
    let mut next = 1;
    if cx.args.get(1).is_some_and(|w| w.text == "reason") {
        let r = cx.arg(2, "<str>")?;
        if has_ctl(&r.text) {
            return perr(r.pos, "reason contains control characters");
        }
        reason = Some(r.text.clone());
        next = 3;
    }
    cx.no_more(next)?;
    Ok(Action::SetStatus { code, reason })
}
