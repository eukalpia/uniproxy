//! Cookie persistence values, as HAProxy writes and reads them (`cookie` in a backend).
//!
//! A persistence cookie is `NAME=SERVER[|LAST[|FIRST]]`. `SERVER` names the server the
//! cookie belongs to. `LAST` and `FIRST` are the last-seen and first-seen dates, present
//! only with `maxidle` / `maxlife`: 30 bits of `(unix_seconds + 3) >> 2`, five base64
//! characters each (HAProxy `s30tob64`, without padding).
//!
//! Everything here works on bytes from the client and never panics on any input.

use std::net::SocketAddr;

/// HAProxy's `COOKIE_DELIM_DATE`: separates the server id from the dates.
const DATE_DELIM: u8 = b'|';
/// Dates more than this many seconds in the future are treated as broken (HAProxy).
const FUTURE_LIMIT: i64 = 86_400;
/// Standard base64 alphabet, as HAProxy's `base64tab`.
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes the low 30 bits of `v` as five base64 characters (HAProxy `s30tob64`).
pub fn s30_to_b64(v: u32) -> [u8; 5] {
    let v = v & 0x3FFF_FFFF;
    std::array::from_fn(|i| B64[((v >> (24 - 6 * i)) & 0x3F) as usize])
}

/// Decodes the first five characters (HAProxy `b64tos30`). `None` if too short or if a
/// character is outside the alphabet.
pub fn b64_to_s30(s: &[u8]) -> Option<u32> {
    let head = s.get(..5)?;
    let mut out = 0u32;
    for &c in head {
        let v = B64.iter().position(|&a| a == c)? as u32;
        out = (out << 6) | v;
    }
    Some(out)
}

/// Finds the value of cookie `name` in a `Cookie` header value (`a=1; SRV=s1`). The name
/// must match exactly (case-sensitive, as HAProxy). The first occurrence wins.
pub fn find_cookie<'a>(header: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    if name.is_empty() {
        return None;
    }
    header.split(|&b| b == b';').find_map(|part| {
        let part = trim(part);
        let eq = part.iter().position(|&b| b == b'=')?;
        (trim(&part[..eq]) == name).then(|| trim(&part[eq + 1..]))
    })
}

/// The `Cookie` header value without every cookie called `name`, or `None` when nothing
/// is left (the header is then dropped).
pub fn strip_cookie(header: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(header.len());
    for part in header.split(|&b| b == b';') {
        let trimmed = trim(part);
        if trimmed.is_empty() {
            continue;
        }
        let is_ours = !name.is_empty()
            && trimmed.iter().position(|&b| b == b'=').is_some_and(|eq| trim(&trimmed[..eq]) == name);
        if is_ours {
            continue;
        }
        if !out.is_empty() {
            out.extend_from_slice(b"; ");
        }
        out.extend_from_slice(trimmed);
    }
    (!out.is_empty()).then_some(out)
}

/// A persistence cookie value, split into its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Persist<'a> {
    /// The server id (may be empty or unknown; the caller checks it).
    pub server: &'a [u8],
    /// Last-seen date, in seconds since the epoch (a multiple of 4).
    pub last: Option<u32>,
    /// First-seen date, in seconds since the epoch (a multiple of 4).
    pub first: Option<u32>,
}

/// Splits a persistence cookie value. A malformed date is ignored; the server part is kept.
pub fn parse_value(v: &[u8]) -> Persist<'_> {
    let Some(bar) = v.iter().position(|&b| b == DATE_DELIM) else {
        return Persist { server: v, last: None, first: None };
    };
    let rest = &v[bar + 1..];
    let (last_part, first_part) = match rest.iter().position(|&b| b == DATE_DELIM) {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    Persist { server: &v[..bar], last: date(last_part), first: first_part.and_then(date) }
}

/// A date field: five base64 characters, seconds since the epoch in 4-second units.
fn date(s: &[u8]) -> Option<u32> {
    b64_to_s30(s).filter(|&v| v > 0).map(|v| v << 2)
}

/// Whether the cookie is too old: idle longer than `maxidle` or alive longer than `maxlife`
/// (seconds). A date more than a day in the future also counts as expired, as in HAProxy.
pub fn expired(now: u32, p: &Persist<'_>, maxidle: Option<u32>, maxlife: Option<u32>) -> bool {
    let now = i64::from(now);
    let too_old = |date: u32, limit: u32| {
        let age = now - i64::from(date);
        age > i64::from(limit) || -age > FUTURE_LIMIT
    };
    matches!((p.first, maxlife), (Some(f), Some(l)) if too_old(f, l))
        || matches!((p.last, maxidle), (Some(d), Some(i)) if too_old(d, i))
}

/// Attributes of an inserted cookie (`httponly`, `secure`, `domain`, `attr`, `maxidle`, `maxlife`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attrs<'a> {
    /// One `Domain=` attribute for each of them, in order.
    pub domains: &'a [String],
    /// Extra attributes, written after `Secure` as they are.
    pub extra: &'a [String],
    pub httponly: bool,
    pub secure: bool,
    pub maxidle: bool,
    pub maxlife: bool,
}

/// The `Set-Cookie` value that persists `server` for `name`, byte for byte as HAProxy
/// writes it: `NAME=SERVER[|LAST[|FIRST]]; path=/[; domain=D][; HttpOnly][; Secure]`.
///
/// `first` is the first-seen date already in the client's cookie, if any; with `maxlife` it
/// is kept, otherwise the current time is used.
pub fn set_cookie(name: &str, server: &str, now: u32, first: Option<u32>, a: &Attrs<'_>) -> String {
    let mut out = format!("{name}={server}");
    if a.maxidle || a.maxlife {
        let last = now.saturating_add(3) >> 2;
        out.push('|');
        out.push_str(std::str::from_utf8(&s30_to_b64(last)).unwrap_or_default());
        if a.maxlife {
            let first_units = first.map_or(last, |f| f >> 2);
            out.push('|');
            out.push_str(std::str::from_utf8(&s30_to_b64(first_units)).unwrap_or_default());
        }
    }
    out.push_str("; path=/");
    push_attrs(&mut out, a);
    out
}

/// The `Set-Cookie` that removes the cookie, for a server that has no cookie value (HAProxy
/// sends it in the same way).
pub fn removal(name: &str, a: &Attrs<'_>) -> String {
    let mut out = format!("{name}=; Expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/");
    push_attrs(&mut out, a);
    out
}

/// `domain`, `HttpOnly`, `Secure` and the extra attributes, in HAProxy's order.
fn push_attrs(out: &mut String, a: &Attrs<'_>) {
    for d in a.domains {
        out.push_str("; domain=");
        out.push_str(d);
    }
    if a.httponly {
        out.push_str("; HttpOnly");
    }
    if a.secure {
        out.push_str("; Secure");
    }
    for attr in a.extra {
        out.push_str("; ");
        out.push_str(attr);
    }
}

/// The server id used when a server has no `cookie:` value: stable for an address (and, with
/// `dynamic_cookie_key`, for that key too). 16 hex digits, safe inside a cookie.
pub fn default_id(addr: SocketAddr, key: Option<&[u8]>) -> String {
    let mut h = 0x6a09_e667_f3bc_c908u64;
    for &b in key.unwrap_or_default() {
        h = mix64(h ^ u64::from(b));
    }
    h = mix64(h ^ u64::from(addr.port()));
    match addr.ip() {
        std::net::IpAddr::V4(a) => h = mix64(h ^ u64::from(u32::from(a))),
        std::net::IpAddr::V6(a) => {
            let v = u128::from(a);
            h = mix64(h ^ (v >> 64) as u64);
            h = mix64(h ^ v as u64);
        }
    }
    format!("{h:016x}")
}

/// [`default_id`] for a server given by name: the id stays when the server moves.
pub fn id_of(name: &str, key: Option<&[u8]>) -> String {
    match name.parse() {
        Ok(addr) => default_id(addr, key),
        Err(_) => {
            let bytes = key.unwrap_or_default().iter().chain(b"\0").copied().chain(name.bytes());
            format!("{:016x}", bytes.fold(0x6a09_e667_f3bc_c908u64, |h, b| mix64(h ^ u64::from(b))))
        }
    }
}

fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Strips spaces and tabs at both ends (HTTP optional whitespace).
fn trim(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(s.len());
    let end = s.iter().rposition(|&b| b != b' ' && b != b'\t').map_or(start, |i| i + 1);
    &s[start..end.max(start)]
}

/// Prefix mode: the server id before `~` in the first `NAME=SRV~VALUE` cookie of `header`.
pub fn prefix_server<'a>(header: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let value = find_cookie(header, name)?;
    let tilde = value.iter().position(|&b| b == b'~')?;
    Some(&value[..tilde])
}

/// Replaces the value of every cookie called `name` in a `Cookie` header with `f(value)`
/// (when `f` returns `Some`). `None` if no value changed.
pub fn map_cookie_values(header: &[u8], name: &[u8], f: impl Fn(&[u8]) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
    let mut changed = false;
    let mut out = Vec::with_capacity(header.len());
    for part in header.split(|&b| b == b';') {
        let trimmed = trim(part);
        if trimmed.is_empty() {
            continue;
        }
        let eq = trimmed.iter().position(|&b| b == b'=');
        let new = match eq {
            Some(eq) if !name.is_empty() && trim(&trimmed[..eq]) == name => {
                f(trim(&trimmed[eq + 1..])).map(|v| {
                    let mut p = name.to_vec();
                    p.push(b'=');
                    p.extend_from_slice(&v);
                    p
                })
            }
            _ => None,
        };
        if !out.is_empty() {
            out.extend_from_slice(b"; ");
        }
        match new {
            Some(p) => {
                changed = true;
                out.extend_from_slice(&p);
            }
            None => out.extend_from_slice(trimmed),
        }
    }
    changed.then_some(out)
}

/// The cookie name of a `Set-Cookie` value (`NAME=VALUE; attrs`), trimmed.
pub fn set_cookie_name(line: &[u8]) -> &[u8] {
    let end = line.iter().position(|&b| b == b'=').unwrap_or(line.len());
    trim(&line[..end])
}

/// Rewrites the value of a `Set-Cookie` line called `name`: `f(old value)` replaces the value,
/// the attributes after `;` are kept. `None` if the line is for another cookie.
pub fn rewrite_set_cookie(line: &[u8], name: &[u8], f: impl FnOnce(&[u8]) -> Vec<u8>) -> Option<Vec<u8>> {
    if set_cookie_name(line) != name {
        return None;
    }
    let eq = line.iter().position(|&b| b == b'=')?;
    let end = line[eq..].iter().position(|&b| b == b';').map_or(line.len(), |i| eq + i);
    let old = trim(&line[eq + 1..end]);
    let mut out = line[..=eq].to_vec();
    out.extend_from_slice(&f(old));
    out.extend_from_slice(&line[end..]);
    Some(out)
}
