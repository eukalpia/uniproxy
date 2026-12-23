//! Site options: connection mode, forwarded, captures, unique-id, send-name header,
//! restrict-names and http-after-response.
//! `unique-id-*`, `http-send-name-header`, `http-restrict-req-hdr-names`, `http-after-response`.

use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Directive;
use uniproxy_config::model::{CaptureSpec, ConnMode, ForwardedParam, RestrictHdrNames};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextRule {
    pub text: String,
    pub line: usize,
    pub inherited: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SiteOpts {
    pub connection: Option<(ConnMode, usize)>,
    pub dontlog_normal: Option<usize>,
    /// Sites never log a connection without a request; TCP listeners do.
    pub dontlog_null: bool,
    pub originalto: Option<usize>,
    pub forwarded: Option<(Vec<ForwardedParam>, usize)>,
    pub send_name: Option<(String, usize)>,
    pub restrict: Option<(RestrictHdrNames, usize)>,
    pub unique_format: Option<(String, usize)>,
    pub unique_header: Option<(String, usize)>,
    pub captures: Vec<(CaptureSpec, bool, usize)>,
    pub after_response: Vec<TextRule>,
}

pub(super) fn option(p: &mut Proxy, name: &str, rest: &[Word], line: usize, cx: &mut Ctx<'_>, negated: bool) -> bool {
    let site = &mut p.site;
    match name {
        "http-keep-alive" | "httpclose" | "http-server-close" => {
            if negated {
                if name == "http-keep-alive" {
                    cx.diags.error(line, "no option http-keep-alive не переносится: UniProxy держит соединения по умолчанию");
                } else {
                    site.connection = Some((ConnMode::KeepAlive, line));
                }
                return true;
            }
            let mode = match name {
                "httpclose" => ConnMode::Close,
                "http-server-close" => ConnMode::ServerClose,
                _ => ConnMode::KeepAlive,
            };
            site.connection = Some((mode, line));
        }
        "dontlog-normal" => site.dontlog_normal = (!negated).then_some(line),
        "dontlognull" => site.dontlog_null = !negated,
        "http-buffer-request" => {}
        "originalto" => {
            if !rest.is_empty() {
                cx.diags.error(line, "option originalto с except или header не переносится: UniProxy задаёт X-Original-To адресом слушателя");
            } else {
                site.originalto = (!negated).then_some(line);
            }
        }
        "forwarded" => forwarded(site, rest, line, cx, negated),
        _ => return false,
    }
    true
}

fn forwarded(site: &mut SiteOpts, rest: &[Word], line: usize, cx: &mut Ctx<'_>, negated: bool) {
    if negated {
        site.forwarded = None;
        return;
    }
    if rest.is_empty() {
        site.forwarded = Some((vec![ForwardedParam::Proto, ForwardedParam::For], line));
        return;
    }
    let mut params = Vec::new();
    for w in rest {
        let param = match w.text.as_str() {
            "proto" => ForwardedParam::Proto,
            "host" => ForwardedParam::Host,
            "by" => ForwardedParam::By,
            "by_port" => ForwardedParam::ByPort,
            "for" => ForwardedParam::For,
            "for_port" => ForwardedParam::ForPort,
            other => {
                cx.diags.error(line, format!("option forwarded: параметр \"{other}\" не переносится (выражения *-expr не поддержаны)"));
                return;
            }
        };
        if !params.contains(&param) {
            params.push(param);
        }
    }
    site.forwarded = Some((params, line));
}

pub(super) fn capture(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [dir, h, name, l, len] = args else {
        cx.diags.error(line, "capture: переносится только форма `capture request|response header <имя> len <n>`");
        return;
    };
    if !(h.is("header") && l.is("len")) {
        cx.diags.error(line, "capture: переносится только форма `capture request|response header <имя> len <n>`");
        return;
    }
    let response = if dir.is("request") {
        false
    } else if dir.is("response") {
        true
    } else {
        cx.diags.error(line, "capture: ожидалось request или response");
        return;
    };
    let Ok(n) = len.text.parse::<usize>() else {
        cx.diags.error(line, format!("capture len: ожидалось число, получено \"{}\"", len.text));
        return;
    };
    if !(1..=4096).contains(&n) {
        cx.diags.error(line, format!("capture len {n} вне диапазона 1..4096"));
        return;
    }
    let spec = CaptureSpec { header: Some(name.text.to_ascii_lowercase()), len: n };
    let slots = p.site.captures.iter().filter(|(_, r, _)| *r == response).count();
    if slots >= 16 {
        cx.diags.error(line, "больше 16 захватов в одном направлении не переносится");
        return;
    }
    p.site.captures.push((spec, response, line));
}

pub(super) fn unique_id(p: &mut Proxy, name: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let [v] = args else {
        cx.diags.error(line, format!("{name}: нужен один аргумент"));
        return;
    };
    if name == "unique-id-format" {
        p.site.unique_format = Some((v.text.clone(), line));
    } else {
        p.site.unique_header = Some((v.text.clone(), line));
    }
}

pub(super) fn send_name_header(p: &mut Proxy, args: &[Word], line: usize) {
    p.site.send_name = match args {
        [v] => Some((v.text.clone(), line)),
        _ => None,
    };
}

/// `http-restrict-req-hdr-names preserve|delete|reject`.
pub(super) fn restrict_names(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let mode = match args {
        [m] if m.is("preserve") => RestrictHdrNames::Preserve,
        [m] if m.is("delete") => RestrictHdrNames::Delete,
        [m] if m.is("reject") => RestrictHdrNames::Reject,
        _ => {
            cx.diags.error(line, "http-restrict-req-hdr-names: ожидалось preserve, delete или reject");
            return;
        }
    };
    p.site.restrict = Some((mode, line));
}

pub(super) fn after_response(p: &mut Proxy, d: &Directive, inherited: bool) {
    p.site.after_response.push(TextRule { text: d.tail(1).to_string(), line: d.line, inherited });
}
