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

/// Splits a non-empty `host [ ":" port ]` with a valid IPv6 literal inside brackets or RFC 3986
/// unreserved reg-name bytes and a port in `0..=65535`.
fn split_host_port(value: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    if value.is_empty() {
        return None;
    }
    let (host, port) = if value[0] == b'[' {
        let close = value.iter().position(|&b| b == b']')?;
        let inner = std::str::from_utf8(&value[1..close]).ok()?;
        inner.parse::<std::net::Ipv6Addr>().ok()?;
        match &value[close + 1..] {
            [] => (&value[..=close], None),
            [b':', port @ ..] => (&value[..=close], Some(port)),
            _ => return None,
        }
    } else {
        match value.iter().position(|&b| b == b':') {
            Some(i) => (&value[..i], Some(&value[i + 1..])),
            None => (value, None),
        }
    };
    if host.first() != Some(&b'[')
        && (host.is_empty()
            || !host
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')))
    {
        return None;
    }
    if let Some(port) = port {
        let digits_ok = !port.is_empty() && port.len() <= 5 && port.iter().all(u8::is_ascii_digit);
        if !digits_ok || port.iter().fold(0u32, |a, &d| a * 10 + u32::from(d - b'0')) > 65_535 {
            return None;
        }
    }
    Some((host, port))
}

/// Whether `value` is a non-empty HTTP `Host` header value (`host[:port]`).
pub(crate) fn is_valid_host(value: &[u8]) -> bool {
    split_host_port(value).is_some()
}

/// Whether `target` is a valid HTTP/1.1 request-target for `method`: non-empty visible ASCII
/// without `#`, in authority-form for `CONNECT`, `*` only for `OPTIONS`, origin-form starting with
/// `/`, or absolute-form `scheme://authority[/...]` without userinfo.
pub(crate) fn is_valid_target(method: &[u8], target: &[u8]) -> bool {
    if target.is_empty() || !target.iter().all(|&b| (0x21..=0x7e).contains(&b) && b != b'#') {
        return false;
    }
    if method == b"CONNECT" {
        return matches!(split_host_port(target), Some((_, Some(_))));
    }
    if target == b"*" {
        return method == b"OPTIONS";
    }
    if target[0] == b'/' {
        return true;
    }
    let Some(sep) = find(target, b"://") else {
        return false;
    };
    let scheme = &target[..sep];
    let scheme_ok = matches!(
        scheme.split_first(),
        Some((first, rest))
            if first.is_ascii_alphabetic()
                && rest.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    );
    let rest = &target[sep + 3..];
    let end = rest.iter().position(|&b| b == b'/' || b == b'?').unwrap_or(rest.len());
    let (authority, after) = rest.split_at(end);
    scheme_ok && !authority.is_empty() && !authority.contains(&b'@') && after.first() != Some(&b'?')
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
