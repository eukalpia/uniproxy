//! Log-format strings (configuration.txt 8.2.6) as used by action values (`set-header`,
//! `return lf-string`, `redirect location`, `set-path`, ...) and by the access log.
//!
//! A format is literal text, `%%`, sample expressions `%[expr]` (through [`AclSet::expr`]), the
//! aliases of the table (`%ci`, `%HU`, `%Tw`, ...), and the connection error fetches of 8.2.4
//! (`%[fc_err]`, `%[ssl_fc_err,hex]`, ...). An item may carry a name `%(name:type)`, flags
//! `%{+Q,-X}`, and the global `%o` sets flags for the items after it. Backreferences `\0`..`\9`
//! are accepted when compiling a replacement format.
//!
//! Values come from two sources: the request and connection context ([`Ctx`]) for sample
//! expressions, and a [`LogInfo`] for the aliases. Rule fields render with [`RuleInfo`], which
//! reads the aliases that rules always had from the context and leaves the rest unknown. An access
//! log renders with [`LogFmt::render_log`].
//!
//! Escaping. Rule fields ([`LogFmt::render`]) use the header-field rule of 8.2.6: a control byte
//! is written as `%` and two hex digits, so no value can end a header line. Access logs
//! ([`LogFmt::render_log`]) use the log escapes of HAProxy's log.c: `#XX` for a byte outside
//! 32..126 and for `#` and `"`, and `{|}` too in the header captures. The module doc of
//! `logfmt/emit.rs` lists the rules.
//!
//! Unknown values: `-` for text and counters, `-1` for timers, nothing in rule fields. HAProxy
//! writes an unknown text as nothing unless the `M` flag is set; here it is `-`, which is what the
//! built-in formats show.

mod alias;
pub mod builtin;
mod emit;
mod flags;
mod info;
mod time;

use regex::bytes::Captures;
use uniproxy_acl::cond::{AclSet, Expr};
use uniproxy_acl::conv::{Effect, Scratch};
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;

pub use info::{LogInfo, LogTime, RuleInfo};

use alias::Alias;
use emit::{Cast, Sink, Style, Value};
use flags::{BIN, CBOR, ENCODE, ESC, JSON, QUOTE};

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
    nodes: Vec<Node>,
    max_backref: Option<usize>,
    /// `JSON` or `CBOR` when the global flags encode the whole line; zero otherwise.
    encode: u16,
    /// The flags common to every `%o` of the line.
    global: u16,
}

#[derive(Clone)]
struct Node {
    /// `%(name)`: the key of the item in JSON and CBOR output.
    name: Option<Box<str>>,
    flags: u16,
    cast: Cast,
    what: What,
}

#[derive(Clone)]
enum What {
    Lit(Vec<u8>),
    /// A run of spaces of a `log-format` line: one space, unless the output already ends with
    /// one or nothing was written yet (log.c, `LOG_FMT_SEPARATOR`).
    Sep,
    Expr(Expr),
    Alias(Alias),
    Backref(usize),
}

impl Node {
    fn plain(what: What) -> Node {
        Node {
            name: None,
            flags: 0,
            cast: Cast::Auto,
            what,
        }
    }
}

enum Piece {
    Percent,
    /// `%o`: the flags it leaves for the items after it.
    Global(u16),
    Node(Node),
}

impl LogFmt {
    /// Compiles `text`. With `backrefs`, `\0`..`\9` become back-references to the captures of
    /// the regular expression of `replace-*` actions; otherwise a backslash is literal.
    pub fn compile(text: &str, acls: &AclSet, backrefs: bool) -> Result<LogFmt, LogFmtError> {
        let fmt = compile_impl(text, acls, backrefs, false)?;
        fmt.no_effects()?;
        Ok(fmt)
    }

    /// As [`LogFmt::compile`], for a field of a rule: there the converters may have effects.
    pub fn compile_rule(text: &str, acls: &AclSet, backrefs: bool) -> Result<LogFmt, LogFmtError> {
        compile_impl(text, acls, backrefs, false)
    }

    /// Whether an item reads bytes that may still come, as an expression does (see
    /// `Expr::eval_with_change`): the value of the format is then not settled yet.
    pub fn reads_changing(&self, ctx: &dyn Ctx, scratch: &mut Scratch) -> bool {
        self.nodes.iter().any(|node| matches!(&node.what, What::Expr(e) if e.eval_with_change(ctx, scratch).1))
    }

    /// Tells `f` what the converters of this format do besides their results.
    pub fn effects(&self, f: &mut dyn FnMut(Effect<'_>)) {
        for node in &self.nodes {
            if let What::Expr(e) = &node.what {
                e.effects(f);
            }
        }
    }

    /// A format that is written outside of a rule has no place for a variable or a capture: the
    /// write would be lost, so it is an error.
    fn no_effects(&self) -> Result<(), LogFmtError> {
        let mut found = None;
        self.effects(&mut |effect| {
            found.get_or_insert(effect.converter());
        });
        match found {
            Some(converter) => Err(LogFmtError { offset: 0, message: format!("{converter}: only a rule can have this converter") }),
            None => Ok(()),
        }
    }

    /// Compiles a `log-format` line of the access log. Its spaces are delimiters: runs of them
    /// become one space, and none is written at the start or after another space (8.2, "spaces
    /// are considered as delimiters and are merged"). The built-in formats are of this kind.
    /// A line is written when the headers are gone: to ask for one is an error, as in HAProxy.
    pub fn compile_log(text: &str, acls: &AclSet) -> Result<LogFmt, LogFmtError> {
        let fmt = compile_impl(text, acls, false, true)?;
        fmt.no_effects()?;
        let gone = fmt.nodes.iter().find_map(|n| match &n.what {
            What::Expr(e) => e.message_fetch(),
            _ => None,
        });
        match gone {
            Some(name) => Err(LogFmtError {
                offset: text.find(name).unwrap_or(0),
                message: format!("'{name}' is gone when the line is written: keep it with 'captures' or 'set-var(txn.x) {name}...'"),
            }),
            None => Ok(fmt),
        }
    }

    /// Compiles the `log-format-sd` line: as [`compile_log`](Self::compile_log), and every item
    /// escapes `"`, `\` and `]` and is never encoded. A value from a client then cannot end the
    /// structured data, whatever the format says.
    pub fn compile_sd(text: &str, acls: &AclSet) -> Result<LogFmt, LogFmtError> {
        let mut fmt = LogFmt::compile_log(text, acls)?;
        fmt.encode = 0;
        fmt.global &= !ENCODE;
        for node in &mut fmt.nodes {
            if matches!(node.what, What::Expr(_) | What::Alias(_)) {
                node.flags = (node.flags & !ENCODE) | ESC;
            }
        }
        Ok(fmt)
    }

    /// The first item that asks for a request, a connection or a server. A `set-var-fmt` of the
    /// global section may have none.
    pub fn asks_of_request(&self) -> Option<String> {
        self.nodes.iter().find_map(|node| match &node.what {
            What::Lit(_) | What::Sep => None,
            What::Expr(e) => (!e.before_any_request()).then(|| e.fetch_name().to_owned()),
            What::Alias(a) => (!a.is_of_process()).then(|| format!("%{a:?}")),
            What::Backref(n) => Some(format!("\\{n}")),
        })
    }

    /// The highest back-reference the format uses, if any.
    pub fn max_backref(&self) -> Option<usize> {
        self.max_backref
    }

    /// Whether it says anything of the connection to the server (`%bi`, `%[bc_src]`, ...).
    pub fn asks_of_server(&self) -> bool {
        self.nodes.iter().any(|n| match &n.what {
            What::Expr(e) => e.asks_of_server(),
            What::Alias(a) => matches!(a, Alias::BackendIp | Alias::BackendPort),
            _ => false,
        })
    }

    /// Whether the format reads a fetch that may need an off-thread answer (`http_auth`,
    /// `http_auth_group`, or an ACL check).
    pub(crate) fn asks_async(&self) -> bool {
        self.nodes.iter().any(|n| match &n.what {
            What::Expr(e) => matches!(e.fetch_name(), "http_auth" | "http_auth_group" | "acl"),
            _ => false,
        })
    }

    /// Whether it has the number of the lines written so far (`%lc`): somebody must count them then.
    pub fn counts_lines(&self) -> bool {
        self.nodes.iter().any(|n| matches!(&n.what, What::Alias(Alias::LogCount)))
    }

    /// A format that is only literal bytes: no `%` items and no back-references.
    pub fn literal(bytes: &[u8]) -> LogFmt {
        let nodes = if bytes.is_empty() {
            Vec::new()
        } else {
            vec![Node::plain(What::Lit(bytes.to_vec()))]
        };
        LogFmt {
            nodes,
            max_backref: None,
            encode: 0,
            global: 0,
        }
    }

    /// Appends the value of a rule field to `out`, in header style.
    pub fn render(
        &self,
        ctx: &dyn Ctx,
        info: &dyn LogInfo,
        scratch: &mut Scratch,
        out: &mut Vec<u8>,
    ) {
        self.run(ctx, info, Style::Header, None, scratch, out);
    }

    /// Like [`LogFmt::render`], with the captures of a regular expression for `\N`.
    pub fn render_with(
        &self,
        ctx: &dyn Ctx,
        info: &dyn LogInfo,
        scratch: &mut Scratch,
        caps: Option<&Captures>,
        out: &mut Vec<u8>,
    ) {
        self.run(ctx, info, Style::Header, caps, scratch, out);
    }

    /// Appends the bytes of the format as they are, with no escapes but those that it asks for (`Q`
    /// and `E`): what a check sends, a body, a variable.
    pub fn render_raw(&self, ctx: &dyn Ctx, info: &dyn LogInfo, scratch: &mut Scratch, out: &mut Vec<u8>) {
        self.run(ctx, info, Style::Raw, None, scratch, out);
    }

    /// Appends one access-log line (no newline) to `out`, with the log escapes. The caller
    /// reuses `out` and `scratch`; rendering allocates nothing for the aliases.
    pub fn render_log(
        &self,
        ctx: &dyn Ctx,
        info: &dyn LogInfo,
        scratch: &mut Scratch,
        out: &mut Vec<u8>,
    ) {
        self.run(ctx, info, Style::Log, None, scratch, out);
    }

    fn run(
        &self,
        ctx: &dyn Ctx,
        info: &dyn LogInfo,
        style: Style,
        caps: Option<&Captures>,
        scratch: &mut Scratch,
        out: &mut Vec<u8>,
    ) {
        let encode = self.encode;
        if encode & JSON != 0 {
            out.push(b'{');
        } else if encode & CBOR != 0 {
            let mut s = Sink {
                out: &mut *out,
                style,
                flags: self.global,
                cast: Cast::Auto,
            };
            s.cbor_byte(0xBF);
        }
        // log.c: a separator writes a space unless the output ends with one, and the output
        // starts as if it did.
        let mut last_isspace = true;
        let mut first = true;
        for node in &self.nodes {
            if encode != 0 {
                // A line encoded as a whole holds the named items only (log.c skips the text
                // and the anonymous items).
                let Some(name) = node.name.as_deref() else {
                    continue;
                };
                if matches!(node.what, What::Lit(_) | What::Sep | What::Backref(_)) {
                    continue;
                }
                let mut s = Sink {
                    out: &mut *out,
                    style,
                    flags: node.flags,
                    cast: node.cast,
                };
                if !first && encode & JSON != 0 {
                    s.out.extend_from_slice(b", ");
                }
                s.key(name.as_bytes());
                first = false;
            } else {
                match &node.what {
                    What::Sep => {
                        if !last_isspace {
                            out.push(b' ');
                            last_isspace = true;
                        }
                        continue;
                    }
                    What::Lit(bytes) => {
                        let before = out.len();
                        emit::put_literal(out, style, bytes);
                        last_isspace = out.len() == before && last_isspace;
                        continue;
                    }
                    _ => {}
                }
            }
            let before = out.len();
            let mut s = Sink {
                out: &mut *out,
                style,
                flags: node.flags,
                cast: node.cast,
            };
            match &node.what {
                What::Lit(_) | What::Sep => {}
                What::Backref(n) => {
                    if let Some(m) = caps.and_then(|c| c.get(*n)) {
                        s.emit(Value::Text {
                            parts: &[m.as_bytes()],
                            hdr: false,
                        });
                    }
                }
                What::Expr(expr) => {
                    let sample = expr.eval(ctx, scratch);
                    s.emit(Value::Sample(sample));
                }
                What::Alias(a) => alias::write(&mut s, info, *a),
            }
            if out.len() != before {
                last_isspace = false;
            }
        }
        if encode & JSON != 0 {
            out.push(b'}');
        } else if encode & CBOR != 0 {
            let mut s = Sink {
                out: &mut *out,
                style,
                flags: self.global,
                cast: Cast::Auto,
            };
            s.cbor_byte(0xFF);
        }
    }
}

/// Appends `text` with the header-field escapes of rule fields (control bytes as `%XX`).
pub(crate) fn put_safe(out: &mut Vec<u8>, text: &[u8]) {
    emit::put_literal(out, Style::Header, text);
}

/// Appends a sample with the rule-field rules; `quote` wraps text and numbers in quotes.
pub(crate) fn put_sample(out: &mut Vec<u8>, sample: Sample<'_>, quote: bool) {
    let mut s = Sink {
        out,
        style: Style::Header,
        flags: if quote { QUOTE } else { 0 },
        cast: Cast::Auto,
    };
    s.emit(Value::Sample(Some(sample)));
}

fn compile_impl(
    text: &str,
    acls: &AclSet,
    backrefs: bool,
    merge: bool,
) -> Result<LogFmt, LogFmtError> {
    let bytes = text.as_bytes();
    let mut nodes: Vec<Node> = Vec::new();
    let mut lit: Vec<u8> = Vec::new();
    // Flags the next item starts with, and flags common to every `%o` (log.c keeps the
    // intersection, and the first `%o` after a set of none starts it).
    let mut def: u16 = 0;
    let mut global: u16 = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let (piece, next) = item(text, acls, i, def)?;
                match piece {
                    Piece::Percent => lit.push(b'%'),
                    Piece::Global(flags) => {
                        def = flags;
                        global = if global == 0 { flags } else { global & flags };
                    }
                    Piece::Node(node) => {
                        flush(&mut lit, &mut nodes);
                        nodes.push(node);
                    }
                }
                i = next;
            }
            b'\\' if backrefs && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                flush(&mut lit, &mut nodes);
                nodes.push(Node::plain(What::Backref(usize::from(bytes[i + 1] - b'0'))));
                i += 2;
            }
            b' ' if merge => {
                flush(&mut lit, &mut nodes);
                nodes.push(Node::plain(What::Sep));
                while bytes.get(i) == Some(&b' ') {
                    i += 1;
                }
            }
            c => {
                lit.push(c);
                i += 1;
            }
        }
    }
    flush(&mut lit, &mut nodes);
    // Postcheck (log.c, lf_expr_postcheck_node_opt): the global encoding and the binary
    // flag reach every item, and an encoded item has no `E` escape.
    for node in &mut nodes {
        let f = if global & ENCODE != 0 {
            (node.flags & !(BIN | ENCODE)) | (global & (BIN | ENCODE))
        } else {
            (node.flags & !BIN) | (global & BIN)
        };
        node.flags = if f & ENCODE != 0 { f & !ESC } else { f };
    }
    let max_backref = nodes
        .iter()
        .filter_map(|n| match n.what {
            What::Backref(n) => Some(n),
            _ => None,
        })
        .max();
    Ok(LogFmt {
        nodes,
        max_backref,
        encode: global & ENCODE,
        global,
    })
}

fn flush(lit: &mut Vec<u8>, nodes: &mut Vec<Node>) {
    if !lit.is_empty() {
        nodes.push(Node::plain(What::Lit(std::mem::take(lit))));
    }
}

fn err<T>(offset: usize, message: impl Into<String>) -> Result<T, LogFmtError> {
    Err(LogFmtError {
        offset,
        message: message.into(),
    })
}

/// Parses the item that starts with `%` at `start`, given the flags `def` that `%o` set before
/// it. Returns the piece and the index after it.
fn item(text: &str, acls: &AclSet, start: usize, def: u16) -> Result<(Piece, usize), LogFmtError> {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    if bytes.get(i) == Some(&b'%') {
        return Ok((Piece::Percent, i + 1));
    }
    let at = |message: String| LogFmtError {
        offset: start,
        message,
    };
    // `%(name:type)`: the name is a JSON or CBOR key; the type forces the output type.
    let mut name: Option<Box<str>> = None;
    let mut cast = Cast::Auto;
    if bytes.get(i) == Some(&b'(') {
        let close = find_from(bytes, i + 1, b')')
            .ok_or_else(|| at("missing ')' after log-format item name".into()))?;
        let inner = &text[i + 1..close];
        let (n, ty) = match inner.split_once(':') {
            Some((n, ty)) => (n, Some(ty)),
            None => (inner, None),
        };
        let valid = n
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-');
        if !valid || (n.is_empty() && ty.is_none()) {
            return Err(at(format!("invalid character in custom name '{n}'")));
        }
        if !n.is_empty() {
            name = Some(n.into());
        }
        if let Some(ty) = ty {
            cast = match ty {
                "str" => Cast::Str,
                "sint" => Cast::SInt,
                "bool" => Cast::Bool,
                "raw" => Cast::Auto,
                _ => {
                    return Err(at(format!(
                        "unexpected output type '{ty}'. Supported types are: str, sint, bool, raw"
                    )));
                }
            };
        }
        i = close + 1;
    }
    // `%{+Q,-X}`: flags of this item.
    let mut flags = def;
    if bytes.get(i) == Some(&b'{') {
        let close = find_from(bytes, i + 1, b'}')
            .ok_or_else(|| at("missing '}' in log-format flags".into()))?;
        flags = flags::apply(def, &text[i + 1..close]).map_err(at)?;
        i = close + 1;
    }
    match bytes.get(i) {
        None => err(start, "truncated '%' item"),
        Some(b'[') => {
            let close = find_from(bytes, i + 1, b']')
                .ok_or_else(|| at("missing ']' in sample expression".into()))?;
            let inner = &text[i + 1..close];
            let what = What::Expr(acls.rule_expr(inner).map_err(|e| at(e.message))?);
            Ok((
                Piece::Node(Node {
                    name,
                    flags,
                    cast,
                    what,
                }),
                close + 1,
            ))
        }
        Some(c) if c.is_ascii_alphanumeric() => {
            let end = bytes[i..]
                .iter()
                .position(|b| !b.is_ascii_alphanumeric())
                .map_or(bytes.len(), |p| i + p);
            let word = &text[i..end];
            if word == "o" {
                return Ok((Piece::Global(flags), end));
            }
            match alias::lookup(word) {
                Some(a) => Ok((
                    Piece::Node(Node {
                        name,
                        flags,
                        cast,
                        what: What::Alias(a),
                    }),
                    end,
                )),
                None => err(start, format!("unknown log-format alias %{word}")),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_format_has_one_node() {
        assert!(LogFmt::literal(b"").nodes.is_empty());
        assert_eq!(LogFmt::literal(b"abc").nodes.len(), 1);
    }

}
