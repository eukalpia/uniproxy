//! Header and URI edits: `replace-header`, `replace-value`, `replace-path`, `replace-uri`, and
//! the name matching of `del-header`.

use regex::bytes::Regex;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use crate::uri;
use super::render;
use crate::logfmt::{LogFmt, RuleInfo};
use crate::rule::{NameKind, NameMatch, UriPart};

impl NameMatch {
    /// Whether a header name matches. Exact, prefix, suffix and substring tests ignore ASCII
    /// case; `reg` is applied as written.
    pub(super) fn matches(&self, name: &[u8]) -> bool {
        match self {
            NameMatch::Str(s) => pattern_matches(NameKind::Str, s.as_bytes(), name),
            NameMatch::Beg(s) => pattern_matches(NameKind::Beg, s.as_bytes(), name),
            NameMatch::End(s) => pattern_matches(NameKind::End, s.as_bytes(), name),
            NameMatch::Sub(s) => pattern_matches(NameKind::Sub, s.as_bytes(), name),
            NameMatch::Reg(re) => re.is_match(name),
        }
    }
}

/// Whether `name` matches `pattern` by `kind`, ignoring ASCII case. An empty substring matches
/// every name, as HAProxy's `sub` does.
pub(super) fn pattern_matches(kind: NameKind, pattern: &[u8], name: &[u8]) -> bool {
    match kind {
        NameKind::Str => name.eq_ignore_ascii_case(pattern),
        NameKind::Beg => name.len() >= pattern.len() && name[..pattern.len()].eq_ignore_ascii_case(pattern),
        NameKind::End => name.len() >= pattern.len() && name[name.len() - pattern.len()..].eq_ignore_ascii_case(pattern),
        NameKind::Sub => pattern.is_empty() || name.windows(pattern.len()).any(|w| w.eq_ignore_ascii_case(pattern)),
    }
}

/// The new `(index, value)` pairs for `replace-header` / `replace-value`, computed against the
/// current view so the format sees the state before this action.
pub(super) fn header_updates(
    view: &dyn Ctx,
    response: bool,
    name: &str,
    re: &Regex,
    fmt: &LogFmt,
    per_value: bool,
    scratch: &mut Scratch,
) -> Vec<(usize, Vec<u8>)> {
    let count = if response {
        view.res_header_count()
    } else {
        view.req_header_count()
    };
    let mut updates = Vec::new();
    for i in 0..count {
        let header = if response {
            view.res_header(i)
        } else {
            view.req_header(i)
        };
        let Some((n, v)) = header else { continue };
        if !n.eq_ignore_ascii_case(name.as_bytes()) {
            continue;
        }
        if per_value {
            if let Some(new) = replace_each_value(v, re, fmt, view, scratch) {
                updates.push((i, new));
            }
        } else if let Some(caps) = re.captures(v) {
            updates.push((i, render(fmt, view, scratch, Some(&caps))));
        }
    }
    updates
}

/// `replace-value`: each comma-separated value is matched on its text without surrounding
/// blanks, and only that text is replaced. Returns `None` when nothing matched.
fn replace_each_value(
    value: &[u8],
    re: &Regex,
    fmt: &LogFmt,
    view: &dyn Ctx,
    scratch: &mut Scratch,
) -> Option<Vec<u8>> {
    let mut changed = false;
    let mut out = Vec::with_capacity(value.len());
    for (k, part) in value.split(|&b| b == b',').enumerate() {
        if k > 0 {
            out.push(b',');
        }
        let lead = part
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let trail = part[lead..]
            .iter()
            .rev()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let core = &part[lead..part.len() - trail];
        match re.captures(core) {
            Some(caps) => {
                changed = true;
                out.extend_from_slice(&part[..lead]);
                fmt.render_with(view, &RuleInfo(view), scratch, Some(&caps), &mut out);
                out.extend_from_slice(&part[part.len() - trail..]);
            }
            None => out.extend_from_slice(part),
        }
    }
    changed.then_some(out)
}

/// The parts of a target. One with a scheme and without a path has the path `/` (RFC 3986 6.2.3), as
/// HAProxy sees it.
fn parts_of(url: &[u8]) -> uri::UriParts<'_> {
    let parts = uri::split(url);
    match parts.path.is_empty() && parts.prefix.windows(3).any(|w| w == b"://") {
        true => uri::UriParts { path: b"/", ..parts },
        false => parts,
    }
}

/// The request target with one part replaced by `value`, or `None` when the result would not be a
/// valid HTTP request-target.
pub(super) fn set_uri_part(view: &dyn Ctx, part: UriPart, value: Vec<u8>) -> Option<Vec<u8>> {
    let value = uri::encode_target(&value, in_path(part));
    if matches!(part, UriPart::Path | UriPart::PathQ) && !value.starts_with(b"/") {
        return None;
    }
    let parts = parts_of(view.url().unwrap_or(b""));
    let no_path = parts.path.is_empty() || parts.path == b"*";
    let new = match part {
        UriPart::Uri => value,
        UriPart::Path if no_path => value,
        UriPart::Path => uri::join(parts.prefix, &value, parts.query),
        UriPart::PathQ if no_path => value,
        UriPart::PathQ => uri::join(parts.prefix, &value, None),
        UriPart::Query => {
            if parts.query.is_none() && value.is_empty() {
                uri::join(parts.prefix, parts.path, None)
            } else {
                uri::join(parts.prefix, parts.path, Some(&value))
            }
        }
    };
    let method = view.method().unwrap_or(b"GET");
    uri::is_valid_target(method, &new).then_some(new)
}

/// Whether the part is only the path: a `?` written there would start the query. The path and
/// query part takes its `?` as the separator.
fn in_path(part: UriPart) -> bool {
    matches!(part, UriPart::Path)
}

/// `replace-path`, `replace-pathq`, `replace-uri`: the regex is matched against the part, and a
/// match replaces the whole part with the format. `None` when there is no match or the result
/// would not be a valid HTTP request-target.
pub(super) fn replace_uri_part(
    view: &dyn Ctx,
    part: UriPart,
    re: &Regex,
    fmt: &LogFmt,
    scratch: &mut Scratch,
) -> Option<Vec<u8>> {
    let url = view.url().unwrap_or(b"");
    let parts = parts_of(url);
    let put = |caps: &regex::bytes::Captures<'_>, scratch: &mut Scratch| {
        let value = render(fmt, view, scratch, Some(caps));
        uri::encode_target(&value, in_path(part))
    };
    let new = match part {
        UriPart::Uri => re.captures(url).map(|caps| put(&caps, scratch))?,
        UriPart::Path => {
            let caps = re.captures(parts.path)?;
            let new_path = put(&caps, scratch);
            if !new_path.starts_with(b"/") {
                return None;
            }
            uri::join(parts.prefix, &new_path, parts.query)
        }
        UriPart::PathQ => {
            let subject = uri::join(b"", parts.path, parts.query);
            let caps = re.captures(&subject)?;
            let new = put(&caps, scratch);
            if !new.starts_with(b"/") {
                return None;
            }
            uri::join(parts.prefix, &new, None)
        }
        UriPart::Query => return None,
    };
    let method = view.method().unwrap_or(b"GET");
    uri::is_valid_target(method, &new).then_some(new)
}
