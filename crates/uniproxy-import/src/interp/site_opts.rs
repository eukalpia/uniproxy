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
    /// `option http-use-proxy-header`
    pub proxy_headers: bool,
    /// `option h1-case-adjust-bogus-client` and `-server`.
    pub case_client: Option<usize>,
    pub case_server: Option<usize>,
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
        "http-buffer-request" => {
            if !negated {
                cx.diags.warn(
                    line,
                    "option http-buffer-request не переносится отдельно: UniProxy буферизует тело запроса только для правил, которые читают req.body",
                );
            }
        }
        "http-use-proxy-header" => site.proxy_headers = !negated,
        "originalto" => {
            if !rest.is_empty() {
                cx.diags.error(line, "option originalto с except или header не переносится: UniProxy задаёт X-Original-To адресом слушателя");
            } else {
                site.originalto = (!negated).then_some(line);
            }
        }
        "h1-case-adjust-bogus-client" => site.case_client = (!negated).then_some(line),
        "h1-case-adjust-bogus-server" => site.case_server = (!negated).then_some(line),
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

/// `capture request|response header <name> len <n>`, and `declare capture request|response len
/// <n>`: a slot for a `capture ... id` rule. The numbers of both kinds go by the order of the lines.
pub(super) fn capture(p: &mut Proxy, keyword: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let words: Vec<&str> = args.iter().map(|w| w.text.as_str()).collect();
    // `capture cookie <name> len <n>` takes the cookie of the request and of the response: a slot in each.
    if let ("capture", ["cookie", name, "len", len]) = (keyword, words.as_slice()) {
        let Ok(len) = len.parse::<usize>() else {
            cx.diags.error(line, format!("capture cookie: len \"{len}\" не число"));
            return;
        };
        if !(1..=4096).contains(&len) {
            cx.diags.error(line, format!("capture cookie: len {len} вне диапазона 1..4096"));
            return;
        }
        for response in [false, true] {
            if p.site.captures.iter().filter(|(_, r, _)| *r == response).count() >= 16 {
                cx.diags.error(line, "больше 16 захватов в одном направлении не переносится");
                return;
            }
            p.site.captures.push((CaptureSpec { header: None, cookie: Some(name.to_string()), len }, response, line));
        }
        return;
    }
    let (dir, header, len) = match (keyword, words.as_slice()) {
        ("capture", [dir, "header", name, "len", len]) => (*dir, Some(name.to_ascii_lowercase()), *len),
        ("declare", ["capture", dir, "len", len]) => (*dir, None, *len),
        ("capture", _) => {
            cx.diags.error(line, "capture: переносится только форма `capture request|response header <имя> len <n>`");
            return;
        }
        _ => {
            cx.diags.error(line, "declare: ожидалось `declare capture request|response len <n>`");
            return;
        }
    };
    let response = match dir {
        "request" => false,
        "response" => true,
        _ => {
            cx.diags.error(line, format!("{keyword}: ожидалось request или response, получено \"{dir}\""));
            return;
        }
    };
    let len = match len.parse::<usize>() {
        Ok(n) if (1..=4096).contains(&n) => n,
        _ => {
            cx.diags.error(line, format!("{keyword}: len \"{len}\" вне диапазона 1..4096"));
            return;
        }
    };
    let slots = p.site.captures.iter().filter(|(_, r, _)| *r == response).count();
    if slots >= 16 {
        cx.diags.error(line, "больше 16 захватов в одном направлении не переносится");
        return;
    }
    p.site.captures.push((CaptureSpec { header, cookie: None, len }, response, line));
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

pub(super) fn send_name_header(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    match args {
        [] => p.site.send_name = None,
        [v] if super::valid_header_name(&v.text) => p.site.send_name = Some((v.text.clone(), line)),
        [v] => cx.diags.error(line, format!("http-send-name-header: имя заголовка \"{}\" недопустимо", v.text)),
        _ => cx.diags.error(line, "http-send-name-header принимает не больше одного имени заголовка"),
    }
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
