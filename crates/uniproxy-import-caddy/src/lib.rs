//! uniproxy-import-caddy: a Caddyfile as a configuration of UniProxy.
//!
//! `source` reads the file with its imports (`lexer`, `tree`), `sites` says which site is where, `flow` turns the
//! directives of a site into rules and routes in the order in which Caddy runs them, `emit` writes them, and
//! `uniproxy_import_base::output` has UniProxy itself read the result. There is a configuration only without errors.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod address;
mod auth;
mod cel;
mod cond;
mod duration;
mod emit;
mod errors;
mod files;
mod flow;
mod glob;
mod headers;
mod json;
mod lexer;
mod log;
mod matcher;
mod options;
mod order;
mod php;
mod proxy;
mod sites;
mod source;
mod steps;
mod test;
mod tls;
mod tree;
mod upstream;
mod values;
mod words;

use std::fmt::Write;

use uniproxy_import_base::diag::Diags;
use uniproxy_import_base::output;
use uniproxy_import_base::refused::Line;
use uniproxy_import_base::text::{format_ms, quote, size};

pub use source::{Here, Nowhere, Place};
pub use uniproxy_import_base::diag::{Diagnostic, Severity};
pub use uniproxy_import_base::output::{Conversion, OWN_BUG};

use flow::Cx;
use tree::Stmt;

/// Converts the text of a Caddyfile. `place` has the environment and the files that it names.
pub fn convert(src: &str, file_name: &str, place: &dyn Place) -> Conversion {
    let mut diags = Diags::new();
    let Some(source) = source::read(src, place, &mut diags) else { return output::failed(diags) };
    let body = body(&source, place, &mut diags);
    let Some(body) = body.filter(|_| !diags.has_errors()) else {
        if !diags.has_errors() {
            diags.error(0, "сайтов нет: переносить нечего");
        }
        return output::failed(diags);
    };
    let mut lines = Vec::new();
    lines_of(&source.options, &mut lines);
    for site in &source.sites {
        lines.push(Line { line: site.spot.line, words: site.words.iter().map(|w| w.text.as_str()).collect(), no_keyword: true, ..Line::default() });
        lines_of(site.body(), &mut lines);
    }
    source.named_routes.values().for_each(|route| lines_of(route.body(), &mut lines));
    output::finish(file_name, &body, diags, &lines)
}

fn lines_of<'a>(all: &'a [Stmt], out: &mut Vec<Line<'a>>) {
    for stmt in all {
        out.push(Line { line: stmt.spot.line, words: stmt.words.iter().map(|w| w.text.as_str()).collect(), ..Line::default() });
        lines_of(stmt.body(), out);
    }
}

fn body(source: &source::Source, place: &dyn Place, diags: &mut Diags) -> Option<String> {
    let mut cx = Cx { diags, place, options: Default::default(), order: Default::default(), named_routes: source.named_routes.clone(), lists: Vec::new(), steps: 0, names: 0, wants_peer: false, reached: Default::default(), said: Vec::new() };
    options::read(&mut cx, &source.options);
    options::trust_of_proxies(&mut cx, &source.sites);
    if source.sites.is_empty() {
        return None;
    }
    let sites = sites::read(&mut cx, &source.sites)?;
    let options = &cx.options;
    let mut out = sites.listen;
    if !options.trusted.is_empty() {
        let _ = writeln!(out, "trusted_proxies: [{}]", options.trusted.iter().map(|n| quote(n)).collect::<Vec<_>>().join(", "));
    }
    if !sites.tls.is_empty() {
        out.push_str("tls:\n");
        sites.tls.iter().for_each(|(key, value)| _ = writeln!(out, "  {key}: {value}"));
    }
    if !sites.acme.is_empty() {
        out.push_str("acme:\n");
        for (name, acme) in &sites.acme {
            let mut keys = Vec::new();
            keys.extend(acme.ca.iter().map(|ca| format!("ca: {}", quote(ca))));
            keys.extend(acme.email.iter().map(|e| format!("email: {}", quote(e))));
            keys.extend(acme.profile.iter().map(|p| format!("profile: {}", quote(p))));
            keys.extend(acme.curve.map(|c| format!("key_curve: {c}")));
            let _ = writeln!(out, "  {name}: {{{}}}", keys.join(", "));
        }
    }
    let mut limits = Vec::new();
    limits.extend(options.read_header.map(|ms| format!("header_timeout: {}", quote(&format_ms(ms)))));
    limits.extend(options.idle.map(|ms| format!("keepalive_timeout: {}", quote(&format_ms(ms)))));
    limits.extend(options.max_header.map(|n| format!("max_header: {}", size(n))));
    if !options.http2 {
        limits.push("http2: {enabled: false}".into());
    }
    if !limits.is_empty() {
        let _ = writeln!(out, "limits: {{{}}}", limits.join(", "));
    }
    out.push_str(&sites.log);
    if let Some(ms) = options.grace {
        let _ = writeln!(out, "run: {{hard_stop_after: {}}}", quote(&format_ms(ms)));
    }
    if !sites.snippets.is_empty() {
        out.push_str("snippets:\n");
        out.push_str(&sites.snippets);
    }
    out.push_str("sites:\n");
    out.push_str(&sites.sites);
    if !cx.lists.is_empty() {
        out.push_str("userlists:\n");
        for (name, users) in &cx.lists {
            let _ = writeln!(out, "  {name}:");
            users.iter().for_each(|(user, hash)| _ = writeln!(out, "    {}: {}", quote(user), quote(hash)));
        }
    }
    Some(out)
}
