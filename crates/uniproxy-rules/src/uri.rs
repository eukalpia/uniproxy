//! Splitting of a request target (`url`) into the parts that the path and query rewrites
//! touch (configuration.txt 4.4, `set-path`, `set-query`, `replace-path`). The
//! `normalize-uri` normalizers live in [`normalize`].

pub mod normalize;

/// A request target split at its path and query. `prefix` is the scheme and authority of an
/// absolute-form target, or empty. A target without a path (authority-form, or `*`) has an
/// empty path, except `*`, whose path is `*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UriParts<'a> {
    pub prefix: &'a [u8],
    pub path: &'a [u8],
    /// The text after the first `?`, present (possibly empty) exactly when a `?` is present.
    pub query: Option<&'a [u8]>,
}

pub fn split(url: &[u8]) -> UriParts<'_> {
    if url == b"*" {
        return UriParts {
            prefix: b"",
            path: b"*",
            query: None,
        };
    }
    let (prefix, rest): (&[u8], &[u8]) = if url.starts_with(b"/") {
        (b"", url)
    } else if let Some(p) = find(url, b"://") {
        let after = p + 3;
        let end = url[after..]
            .iter()
            .position(|&c| c == b'/' || c == b'?')
            .map_or(url.len(), |i| after + i);
        (&url[..end], &url[end..])
    } else {
        // Authority-form (CONNECT) or something that is not a target: no path at all.
        return UriParts {
            prefix: url,
            path: b"",
            query: None,
        };
    };
    match rest.iter().position(|&c| c == b'?') {
        Some(q) => UriParts {
            prefix,
            path: &rest[..q],
            query: Some(&rest[q + 1..]),
        },
        None => UriParts {
            prefix,
            path: rest,
            query: None,
        },
    }
}

/// Builds `prefix + path + ?query` (the `?` only when `query` is present).
pub fn join(prefix: &[u8], path: &[u8], query: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + path.len() + query.map_or(0, |q| q.len() + 1));
    out.extend_from_slice(prefix);
    out.extend_from_slice(path);
    if let Some(q) = query {
        out.push(b'?');
        out.extend_from_slice(q);
    }
    out
}

/// Percent-encodes what may not stand in a request target: bytes outside 0x21..=0x7e, and `#`.
/// With `in_path` the `?` is encoded too, so that it cannot start the query. `%` is kept: an
/// operator's escapes are written as they are.
pub fn encode_target(value: &[u8], in_path: bool) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(value.len());
    for &b in value {
        if (0x21..=0x7e).contains(&b) && b != b'#' && !(in_path && b == b'?') {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(HEX[usize::from(b >> 4)]);
            out.push(HEX[usize::from(b & 15)]);
        }
    }
    out
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
