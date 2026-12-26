//! Site keys: `options`, `captures`, `unique_id`, `client_auth` and `errors`. Only non-default values.
use super::quote;
use std::fmt::Write;
use uniproxy_config::model::{
    CaptureSpec, CertErrors, ClientAuth, ConnMode, ErrorAction, ErrorEntry, ForwardedParam, RestrictHdrNames, Site, SiteOptions, UniqueId,
};

pub(super) fn site_lines(out: &mut String, indent: &str, s: &Site) {
    if let Some(o) = options(&s.options) {
        let _ = writeln!(out, "{indent}options: {o}");
    }
    if let Some(c) = captures(s) {
        let _ = writeln!(out, "{indent}captures: {c}");
    }
    if let Some(u) = &s.unique_id {
        let _ = writeln!(out, "{indent}unique_id: {}", unique_id(u));
    }
    if let Some(a) = &s.client_auth {
        let _ = writeln!(out, "{indent}client_auth: {}", client_auth(a));
    }
    if let Some(n) = &s.errorfiles {
        let _ = writeln!(out, "{indent}errorfiles: {}", quote(n));
    }
    if !s.errors.is_empty() {
        let items: Vec<String> = s.errors.iter().map(error_entry).collect();
        let _ = writeln!(out, "{indent}errors: {{{}}}", items.join(", "));
    }
}

fn options(o: &SiteOptions) -> Option<String> {
    let mut parts = Vec::new();
    match o.connection {
        ConnMode::KeepAlive => {}
        ConnMode::Close => parts.push("connection: close".to_string()),
        ConnMode::ServerClose => parts.push("connection: server-close".to_string()),
    }
    if o.dontlog_normal {
        parts.push("dontlog_normal: true".into());
    }
    if o.originalto {
        parts.push("originalto: true".into());
    }
    if o.proxy_headers {
        parts.push("proxy_headers: true".into());
    }
    if o.forwarded == [ForwardedParam::Proto, ForwardedParam::For] {
        parts.push("forwarded: true".into());
    } else if !o.forwarded.is_empty() {
        let names: Vec<&str> = o.forwarded.iter().map(forwarded_name).collect();
        parts.push(format!("forwarded: [{}]", names.join(", ")));
    }
    if let Some(h) = &o.send_name_header {
        parts.push(format!("send_name_header: {}", quote(h)));
    }
    for (key, names) in [("h1_case_client", &o.h1_case_client), ("h1_case_server", &o.h1_case_server)] {
        if !names.is_empty() {
            let names: Vec<String> = names.iter().map(|n| quote(n)).collect();
            parts.push(format!("{key}: [{}]", names.join(", ")));
        }
    }
    match o.restrict_req_hdr_names {
        None => {}
        Some(RestrictHdrNames::Preserve) => parts.push("restrict_req_hdr_names: preserve".into()),
        Some(RestrictHdrNames::Delete) => parts.push("restrict_req_hdr_names: delete".into()),
        Some(RestrictHdrNames::Reject) => parts.push("restrict_req_hdr_names: reject".into()),
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("{{{}}}", parts.join(", ")))
    }
}

fn forwarded_name(f: &ForwardedParam) -> &'static str {
    match f {
        ForwardedParam::Proto => "proto",
        ForwardedParam::Host => "host",
        ForwardedParam::By => "by",
        ForwardedParam::ByPort => "by_port",
        ForwardedParam::For => "for",
        ForwardedParam::ForPort => "for_port",
    }
}

fn captures(s: &Site) -> Option<String> {
    let c = &s.captures;
    if c.request.is_empty() && c.response.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    if !c.request.is_empty() {
        parts.push(format!("request: [{}]", c.request.iter().map(capture).collect::<Vec<_>>().join(", ")));
    }
    if !c.response.is_empty() {
        parts.push(format!("response: [{}]", c.response.iter().map(capture).collect::<Vec<_>>().join(", ")));
    }
    Some(format!("{{{}}}", parts.join(", ")))
}

fn capture(c: &CaptureSpec) -> String {
    match (&c.header, &c.cookie) {
        (Some(h), _) => format!("{{header: {}, len: {}}}", quote(h), c.len),
        (None, Some(name)) => format!("{{cookie: {}, len: {}}}", quote(name), c.len),
        (None, None) => format!("{{len: {}}}", c.len),
    }
}

fn unique_id(u: &UniqueId) -> String {
    match &u.header {
        Some(h) => format!("{{format: {}, header: {}}}", quote(&u.format), quote(h)),
        None => format!("{{format: {}}}", quote(&u.format)),
    }
}

pub(super) fn client_auth(a: &ClientAuth) -> String {
    let verify = if a.required { "required" } else { "optional" };
    let crl = a.crl.as_ref().map(|p| format!(", crl: {}", quote(&p.display().to_string()))).unwrap_or_default();
    let names = if a.ca_names { "" } else { ", ca_names: false" };
    let verify_ca = a.ca_verify.as_ref().map(|p| format!(", ca_verify: {}", quote(&p.display().to_string()))).unwrap_or_default();
    let errors = |key: &str, set: CertErrors| match set.names().as_slice() {
        [] => String::new(),
        ["all"] => format!(", {key}: all"),
        names => format!(", {key}: [{}]", names.join(", ")),
    };
    let ignored = errors("ignore_errors", a.ignored.leaf) + &errors("ignore_ca_errors", a.ignored.ca);
    format!("{{ca: {}, verify: {verify}{crl}{names}{verify_ca}{ignored}}}", quote(&a.ca.display().to_string()))
}

fn error_entry(e: &ErrorEntry) -> String {
    let value = match &e.action {
        ErrorAction::File(p) => quote(&p.display().to_string()),
        ErrorAction::Loc { url, code } => format!("{{loc: {}, code: {code}}}", quote(url)),
        ErrorAction::Text { content_type, body, headers } => super::text_page(content_type, body, headers),
    };
    format!("{}: {value}", quote(&e.code.to_string()))
}
