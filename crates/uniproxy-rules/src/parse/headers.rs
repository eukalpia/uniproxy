//! URI and header actions (`replace-path`, `replace-uri`, `del-header`) and the `capture`
//! action.

use uniproxy_acl::cond::ParseError;
use crate::rule::{Action, NameMatch, UriPart};
use super::{Cx, PResult, perr};

pub(super) fn uri_fmt(cx: &Cx, part: UriPart) -> PResult<Action> {
    let fmt = cx.fmt(cx.arg(0, "<fmt>")?, false)?;
    cx.no_more(1)?;
    Ok(Action::SetUri { part, fmt })
}

pub(super) fn replace_uri(cx: &Cx, part: UriPart) -> PResult<Action> {
    let re_w = cx.arg(0, "<regex>")?;
    let re = cx.regex(re_w)?;
    let fmt_w = cx.arg(1, "<fmt>")?;
    let fmt = cx.fmt(fmt_w, true)?;
    cx.check_backrefs(&fmt, &re, fmt_w)?;
    cx.no_more(2)?;
    Ok(Action::ReplaceUri { part, re, fmt })
}

pub(super) fn del_header(cx: &Cx) -> PResult<Action> {
    let name_w = cx.arg(0, "<name>")?;
    let mut method = "str";
    let mut method_w = None;
    let mut next = 1;
    if cx.args.get(1).is_some_and(|w| w.text == "-m") {
        let m = cx.arg(2, "matching method")?;
        method = m.text.as_str();
        method_w = Some(m);
        next = 3;
    }
    cx.no_more(next)?;
    let nm = match method {
        "str" => NameMatch::Str(cx.token(name_w)?),
        "beg" => NameMatch::Beg(cx.token(name_w)?),
        "end" => NameMatch::End(cx.token(name_w)?),
        "sub" => NameMatch::Sub(cx.token(name_w)?),
        "reg" => NameMatch::Reg(cx.regex(name_w)?),
        other => {
            let pos = method_w.map_or(name_w.pos, |w| w.pos);
            return perr(pos, format!("unknown matching method '{other}'"));
        }
    };
    Ok(Action::DelHeader(nm))
}

pub(super) fn capture(cx: &Cx) -> PResult<Action> {
    let expr = cx.expr(cx.arg(0, "<sample>")?)?;
    let key = cx.arg(1, "len <length>")?;
    match key.text.as_str() {
        "len" => {
            let n = cx.arg(2, "<length>")?;
            let len: usize = n.text.parse().map_err(|_| ParseError {
                pos: n.pos,
                message: "capture length must be a number".into(),
            })?;
            if len == 0 {
                return perr(n.pos, "capture length must be at least 1");
            }
            cx.no_more(3)?;
            Ok(Action::Capture { expr, id: None, len: Some(len) })
        }
        "id" => {
            if cx.phase.is_tcp() {
                return perr(key.pos, "capture id is for HTTP rules; TCP captures take len");
            }
            let n = cx.arg(2, "<id>")?;
            let id: usize = n.text.parse().map_err(|_| ParseError {
                pos: n.pos,
                message: "capture id must be a number".into(),
            })?;
            cx.no_more(3)?;
            Ok(Action::Capture { expr, id: Some(id), len: None })
        }
        other => perr(key.pos, format!("unexpected argument '{other}'")),
    }
}
