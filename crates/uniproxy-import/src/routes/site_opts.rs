//! Site options from the frontend and its backends: connection mode, headers, captures,
//! unique-id, error pages, http-after-response and client certificates.
use super::rules::rule_text;
use crate::interp::{Ctx, Proxy};
use crate::sections::Kind;
use std::collections::HashSet;
use uniproxy_config::model::{
    Captures, ClientAuth, ConnMode, ForwardedParam, RestrictHdrNames, RuleText, Site, SiteOptions, UniqueId,
};

pub(super) fn apply(
    site: &mut Site,
    front: &Proxy,
    used: &[&Proxy],
    client_auth: Option<ClientAuth>,
    pages: &HashSet<String>,
    cx: &mut Ctx<'_>,
) -> Option<()> {
    site.client_auth = client_auth;
    let all: Vec<&Proxy> = std::iter::once(front).chain(used.iter().copied().filter(|b| !std::ptr::eq(*b, front))).collect();
    site.options = site_options(&all, cx)?;
    site.captures = captures(front);
    site.unique_id = unique_id(front, cx);
    site.http_after_response = after_response(front);
    errors(site, front, used, pages, cx)
}

fn site_options(all: &[&Proxy], cx: &mut Ctx<'_>) -> Option<SiteOptions> {
    let mut o = SiteOptions::default();
    let conn: Vec<(ConnMode, usize)> = all.iter().filter_map(|p| p.site.connection).collect();
    o.connection = unify(conn, "режим соединения (httpclose, http-server-close, http-keep-alive)", cx)?.unwrap_or_default();
    o.dontlog_normal = all.iter().any(|p| p.site.dontlog_normal.is_some());
    o.originalto = all.iter().any(|p| p.site.originalto.is_some());
    o.proxy_headers = all.iter().any(|p| p.site.proxy_headers);
    let fwd: Vec<(Vec<ForwardedParam>, usize)> = all.iter().filter_map(|p| p.site.forwarded.clone()).collect();
    o.forwarded = unify(fwd, "option forwarded", cx)?.unwrap_or_default();
    let names: Vec<(String, usize)> = all.iter().filter_map(|p| p.site.send_name.clone()).collect();
    o.send_name_header = unify(names, "http-send-name-header", cx)?;
    let restrict: Vec<(RestrictHdrNames, usize)> = all.iter().filter_map(|p| p.site.restrict).collect();
    o.restrict_req_hdr_names = unify(restrict, "http-restrict-req-hdr-names", cx)?;
    // The client is the frontend's side, the servers are the backends'.
    if all[0].site.case_client.is_some() {
        o.h1_case_client = cx.h1_case.names();
    }
    let servers: Vec<bool> = all.iter().filter(|p| p.is_backend()).map(|p| p.site.case_server.is_some()).collect();
    if servers.contains(&true) {
        if servers.contains(&false) {
            cx.diags.warn(all[0].line, "option h1-case-adjust-bogus-server есть не у всех backend сайта: имена меняются для всех его серверов");
        }
        o.h1_case_server = cx.h1_case.names();
    }
    Some(o)
}

fn unify<T: PartialEq + Clone>(items: Vec<(T, usize)>, what: &str, cx: &mut Ctx<'_>) -> Option<Option<T>> {
    let Some((first, _)) = items.first().cloned() else {
        return Some(None);
    };
    for (v, line) in &items[1..] {
        if *v != first {
            cx.diags.error(*line, format!("{what} задан по-разному во фронтенде и бэкендах: UniProxy держит один режим на сайт"));
            return None;
        }
    }
    Some(Some(first))
}

fn captures(front: &Proxy) -> Captures {
    let mut c = Captures::default();
    for (spec, response, _) in &front.site.captures {
        if *response {
            c.response.push(spec.clone());
        } else {
            c.request.push(spec.clone());
        }
    }
    c
}

fn unique_id(front: &Proxy, cx: &mut Ctx<'_>) -> Option<UniqueId> {
    match (&front.site.unique_format, &front.site.unique_header) {
        (Some((format, _)), header) => Some(UniqueId { format: format.clone(), header: header.as_ref().map(|(h, _)| h.clone()) }),
        (None, Some((_, line))) => {
            cx.diags.warn(*line, "unique-id-header без unique-id-format не действует: id запроса не строится");
            None
        }
        (None, None) => None,
    }
}

fn after_response(front: &Proxy) -> Vec<RuleText> {
    front.site.after_response.iter().map(|r| rule_text(&r.text, r.line)).collect()
}

fn errors(site: &mut Site, front: &Proxy, used: &[&Proxy], pages: &HashSet<String>, cx: &mut Ctx<'_>) -> Option<()> {
    for b in used.iter().filter(|b| !std::ptr::eq(**b, front)) {
        let pages = b.errors.iter().filter(|page| !front.errors.contains(page)).map(|(e, line)| (format!("errorfile/errorloc {}", e.code), *line));
        let lists = b.errorfiles.iter().filter(|list| front.errorfiles.as_ref() != Some(list)).map(|(name, line)| (format!("errorfiles {name}"), *line));
        for (what, line) in pages.chain(lists) {
            // What `defaults` give the frontend as well is there. (They stand above the section.)
            if line > b.line {
                cx.diags.error(line, format!("{what} в бэкенде не переносится: страницы ошибок UniProxy задаются на сайт, а не на маршрут"));
                return None;
            }
            cx.diags.warn(line, format!("{what} из defaults: у фронтенда со строки {} другая страница, и бэкенд отвечает ею же", front.line));
        }
    }
    if let Some((name, line)) = &front.errorfiles {
        if !pages.contains(name) {
            cx.diags.error(*line, format!("errorfiles: секция http-errors \"{name}\" не найдена"));
            return None;
        }
        site.errorfiles = Some(name.clone());
    }
    site.errors = front.errors.iter().map(|(e, _)| e.clone()).collect();
    Some(())
}

pub(super) fn after_response_of(front: &Proxy, back: &Proxy, cx: &mut Ctx<'_>) -> Option<Vec<RuleText>> {
    if std::ptr::eq(front, back) {
        return Some(Vec::new());
    }
    if let Some(r) = back.site.after_response.first() {
        if back.kind == Kind::Listen {
            cx.diags.error(r.line, "http-after-response в listen, который служит бэкендом другого фронтенда, не переносится");
            return None;
        }
        return Some(back.site.after_response.iter().map(|r| rule_text(&r.text, r.line)).collect());
    }
    Some(Vec::new())
}
