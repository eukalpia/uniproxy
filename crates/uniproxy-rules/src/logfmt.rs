//! Log-format strings (configuration.txt 8.2.6) as used by action values: `set-header`,
//! `return lf-string`, `redirect location`, `set-path`, and so on.
//!
//! Supported items: literal text, `%%`, sample expressions `%[expr]` (through
//! [`AclSet::expr`]), the request and connection aliases `%ci %cp %fi %fp %HM %HU %HP %HPO %HQ
//! %HV`, and the flag `Q` (`%{+Q}`). Backreferences `\0`..`\9` are accepted when compiling a
//! replacement format. Other aliases are a compile error: `%H %ID %T %Tl %Ts %t ...` need a
//! clock, a unique id or the local host name, which `Ctx` does not provide.
//!
//! Output for header values, paths and reasons is made safe the way HAProxy does it for header
//! fields (8.2.6): a control byte other than TAB, including CR, LF and NUL, is written as `%`
//! followed by its two hex digits, so no rendered value can end a header line.

use std::io::Write as _;

use regex::bytes::Captures;
use uniproxy_acl::cond::{AclSet, Expr};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;

use crate::uri;

/// A log-format compile error, with the byte offset of the offending item in the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFmtError {
    pub offset: usize,
    pub message: String,
}

impl std::fmt::Display for LogFmtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (at byte {})", self.message, self.offset)
    }
}

impl std::error::Error for LogFmtError {}

/// A compiled log-format string.
#[derive(Clone)]
pub struct LogFmt {
    items: Vec<Item>,
    max_backref: Option<usize>,
}

#[derive(Clone)]
enum Item {
    Lit(Vec<u8>),
    Sample { expr: Expr, quote: bool },
    Alias { alias: Alias, quote: bool },
    Backref(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alias {
    ClientIp,
    ClientPort,
    FrontendIp,
    FrontendPort,
    Method,
    Uri,
    UriNoQuery,
    UriPath,
    Query,
    Version,
}

/// Aliases of configuration.txt 8.2.6 that this crate cannot supply.
const UNSUPPORTED: &[&str] = &[
    "H", "ID", "T", "Tl", "Ts", "t", "ms", "Ta", "tr", "trg", "trl", "o", "OG",
];

enum Piece {
    Percent,
    Item(Item),
}

impl LogFmt {
    /// Compiles `text`. With `backrefs`, `\0`..`\9` become back-references to the captures of
    /// the regular expression of `replace-*` actions; otherwise a backslash is literal.
    pub fn compile(text: &str, acls: &AclSet, backrefs: bool) -> Result<LogFmt, LogFmtError> {
        let bytes = text.as_bytes();
        let mut items = Vec::new();
        let mut lit: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'%' => {
                    let (piece, next) = item(text, acls, i)?;
                    match piece {
                        Piece::Percent => lit.push(b'%'),
                        Piece::Item(it) => {
                            flush(&mut lit, &mut items);
                            items.push(it);
                        }
                    }
                    i = next;
                }
                b'\\' if backrefs && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                    flush(&mut lit, &mut items);
                    items.push(Item::Backref(usize::from(bytes[i + 1] - b'0')));
                    i += 2;
                }
                c => {
                    lit.push(c);
                    i += 1;
                }
            }
        }
        flush(&mut lit, &mut items);
        let max_backref = items
            .iter()
            .filter_map(|it| match it {
                Item::Backref(n) => Some(*n),
                _ => None,
            })
            .max();
        Ok(LogFmt { items, max_backref })
    }

    /// A format that is only literal bytes: no `%` items and no back-references.
    pub fn literal(bytes: &[u8]) -> LogFmt {
        let items = if bytes.is_empty() {
            Vec::new()
        } else {
            vec![Item::Lit(bytes.to_vec())]
        };
        LogFmt {
            items,
            max_backref: None,
        }
    }

    /// The highest back-reference the format uses, if any.
    pub fn max_backref(&self) -> Option<usize> {
        self.max_backref
    }

    /// Appends the rendered value to `out`.
    pub fn render(&self, ctx: &dyn Ctx, scratch: &mut Scratch, out: &mut Vec<u8>) {
        self.render_with(ctx, scratch, None, out);
    }

    /// Like [`LogFmt::render`], with the captures of a regular expression for `\N`.
    pub fn render_with(
        &self,
        ctx: &dyn Ctx,
        scratch: &mut Scratch,
        caps: Option<&Captures>,
        out: &mut Vec<u8>,
    ) {
        for item in &self.items {
            match item {
                Item::Lit(b) => put_safe(out, b),
                Item::Sample { expr, quote } => {
                    if let Some(s) = expr.eval(ctx, scratch) {
                        put_sample(out, &s, *quote);
                    }
                }
                Item::Alias { alias, quote } => put_alias(out, ctx, *alias, *quote),
                Item::Backref(n) => {
                    if let Some(m) = caps.and_then(|c| c.get(*n)) {
                        put_safe(out, m.as_bytes());
                    }
                }
            }
        }
    }
}

fn flush(lit: &mut Vec<u8>, items: &mut Vec<Item>) {
    if !lit.is_empty() {
        items.push(Item::Lit(std::mem::take(lit)));
    }
}

fn err<T>(offset: usize, message: impl Into<String>) -> Result<T, LogFmtError> {
    Err(LogFmtError {
        offset,
        message: message.into(),
    })
}

/// Parses the item that starts with `%` at `start`. Returns the piece and the index after it.
fn item(text: &str, acls: &AclSet, start: usize) -> Result<(Piece, usize), LogFmtError> {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    if bytes.get(i) == Some(&b'%') {
        return Ok((Piece::Percent, i + 1));
    }
    let mut quote = false;
    if bytes.get(i) == Some(&b'{') {
        let close = find_from(bytes, i + 1, b'}').ok_or(LogFmtError {
            offset: start,
            message: "missing '}' in log-format flags".into(),
        })?;
        quote = flags_quote(&text[i + 1..close]).map_err(|m| LogFmtError {
            offset: start,
            message: m,
        })?;
        i = close + 1;
    }
    match bytes.get(i) {
        None => err(start, "truncated '%' item"),
        Some(b'[') => {
            let close = find_from(bytes, i + 1, b']').ok_or(LogFmtError {
                offset: start,
                message: "missing ']' in sample expression".into(),
            })?;
            let expr = acls.expr(&text[i + 1..close]).map_err(|e| LogFmtError {
                offset: start,
                message: e.message,
            })?;
            Ok((Piece::Item(Item::Sample { expr, quote }), close + 1))
        }
        Some(b'(') => err(start, "named log-format items are not supported"),
        Some(c) if c.is_ascii_alphanumeric() => {
            let end = bytes[i..]
                .iter()
                .position(|b| !b.is_ascii_alphanumeric())
                .map_or(bytes.len(), |p| i + p);
            let name = &text[i..end];
            if UNSUPPORTED.contains(&name) {
                return err(
                    start,
                    format!("not implemented yet: log-format alias %{name}"),
                );
            }
            match alias_named(name) {
                Some(alias) => Ok((Piece::Item(Item::Alias { alias, quote }), end)),
                None => err(start, format!("unknown log-format alias %{name}")),
            }
        }
        Some(_) => err(start, "invalid log-format item"),
    }
}

fn find_from(bytes: &[u8], from: usize, want: u8) -> Option<usize> {
    bytes
        .get(from..)?
        .iter()
        .position(|&b| b == want)
        .map(|p| from + p)
}

fn alias_named(name: &str) -> Option<Alias> {
    Some(match name {
        "ci" => Alias::ClientIp,
        "cp" => Alias::ClientPort,
        "fi" => Alias::FrontendIp,
        "fp" => Alias::FrontendPort,
        "HM" => Alias::Method,
        "HU" => Alias::Uri,
        "HP" => Alias::UriNoQuery,
        "HPO" => Alias::UriPath,
        "HQ" => Alias::Query,
        "HV" => Alias::Version,
        _ => return None,
    })
}

/// Reads the `{+Q,-Q}` flags of an item. Only `Q` is implemented.
fn flags_quote(list: &str) -> Result<bool, String> {
    let mut quote = false;
    for flag in list.split(',').map(str::trim).filter(|f| !f.is_empty()) {
        let mut chars = flag.chars();
        let sign = chars.next();
        if !matches!(sign, Some('+' | '-')) {
            return Err("log-format flag needs a '+' or '-' sign".into());
        }
        match chars.as_str() {
            "Q" => quote = sign == Some('+'),
            other => return Err(format!("unsupported log-format flag '{other}'")),
        }
    }
    Ok(quote)
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn is_unsafe(b: u8) -> bool {
    (b < 0x20 && b != b'\t') || b == 0x7f
}

fn put_one(out: &mut Vec<u8>, b: u8) {
    if is_unsafe(b) {
        out.push(b'%');
        out.push(HEX[usize::from(b >> 4)]);
        out.push(HEX[usize::from(b & 15)]);
    } else {
        out.push(b);
    }
}

/// Appends bytes with control characters encoded as `%XX`.
pub(crate) fn put_safe(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        put_one(out, b);
    }
}

/// Appends the concatenation of `parts`, quoted when `quote` is set. Quoting wraps the value in
/// double quotes and escapes `"` and `\`.
fn put_parts(out: &mut Vec<u8>, quote: bool, parts: &[&[u8]]) {
    if quote {
        out.push(b'"');
        for part in parts {
            for &b in *part {
                if b == b'"' || b == b'\\' {
                    out.push(b'\\');
                    out.push(b);
                } else {
                    put_one(out, b);
                }
            }
        }
        out.push(b'"');
    } else {
        for part in parts {
            put_safe(out, part);
        }
    }
}

fn put_display(out: &mut Vec<u8>, quote: bool, value: &dyn std::fmt::Display) {
    if quote {
        out.push(b'"');
    }
    let _ = write!(out, "{value}");
    if quote {
        out.push(b'"');
    }
}

/// Renders a sample as text: strings and binaries as their bytes, integers in decimal, booleans
/// as `1` or `0`, addresses in their usual text form.
pub(crate) fn put_sample(out: &mut Vec<u8>, sample: &Sample<'_>, quote: bool) {
    match sample {
        Sample::Str(b) | Sample::Bin(b) => put_parts(out, quote, &[b]),
        Sample::Int(v) => put_display(out, quote, v),
        Sample::Bool(b) => put_display(out, quote, &u8::from(*b)),
        Sample::Ip(ip) => put_display(out, quote, ip),
    }
}

fn put_alias(out: &mut Vec<u8>, ctx: &dyn Ctx, alias: Alias, quote: bool) {
    match alias {
        Alias::ClientIp => {
            if let Some(a) = ctx.src() {
                put_display(out, quote, &a.ip());
            }
        }
        Alias::ClientPort => {
            if let Some(a) = ctx.src() {
                put_display(out, quote, &a.port());
            }
        }
        Alias::FrontendIp => {
            if let Some(a) = ctx.dst() {
                put_display(out, quote, &a.ip());
            }
        }
        Alias::FrontendPort => {
            if let Some(a) = ctx.dst() {
                put_display(out, quote, &a.port());
            }
        }
        Alias::Method => {
            if let Some(m) = ctx.method() {
                put_parts(out, quote, &[m]);
            }
        }
        Alias::Uri => {
            if let Some(u) = ctx.url() {
                put_parts(out, quote, &[u]);
            }
        }
        Alias::UriNoQuery => {
            if let Some(u) = ctx.url() {
                let p = uri::split(u);
                put_parts(out, quote, &[p.prefix, p.path]);
            }
        }
        Alias::UriPath => {
            if let Some(u) = ctx.url() {
                put_parts(out, quote, &[uri::split(u).path]);
            }
        }
        Alias::Query => {
            if let Some(q) = ctx.url().and_then(|u| uri::split(u).query) {
                put_parts(out, quote, &[b"?", q]);
            }
        }
        Alias::Version => {
            if let Some(v) = ctx.http_version() {
                put_parts(out, quote, &[b"HTTP/", v]);
            }
        }
    }
}
