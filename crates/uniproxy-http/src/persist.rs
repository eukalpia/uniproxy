//! Cookie persistence for HTTP routes (HAProxy `cookie` in a backend).
//!
//! Three modes, as in HAProxy:
//! - `insert`: UniProxy sets its own cookie (`NAME=SERVER[|dates]`) on the answer; the request
//!   side reads it back, and `indirect` removes it before the request goes on.
//! - `rewrite`: the server sets `NAME=...`; UniProxy replaces the value with the server id.
//! - `prefix`: the server sets `NAME=...`; UniProxy puts `SERVER~` in front of the value, and
//!   removes that prefix from every request before the server sees it.
//!
//! The pure parsing and formatting lives in `uniproxy_core::cookie`.

use uniproxy_config::model::{CookieMode, CookiePersist};
use uniproxy_core::cookie::{self, Attrs};
use uniproxy_h1::Header;

/// A route's cookie persistence, ready for the request path.
#[derive(Debug, Clone)]
pub(crate) struct CookieRt {
    name: String,
    mode: CookieMode,
    preserve: bool,
    indirect: bool,
    nocache: bool,
    domains: Vec<String>,
    attrs: Vec<String>,
    postonly: bool,
    httponly: bool,
    secure: bool,
    maxidle: Option<u32>,
    maxlife: Option<u32>,
}

/// The client's persistence cookie, when it is still valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Req {
    /// The server id the cookie names.
    pub server: Vec<u8>,
    /// The first-seen date it carries, if any.
    pub first: Option<u32>,
}

/// What `indirect` (or prefix removal) does to one request header.
pub(crate) enum Rewrite {
    Keep,
    /// The `Cookie` field with the rewritten value.
    Replace(Vec<u8>),
    /// A `Cookie` field that held nothing else.
    Drop,
}

impl CookieRt {
    pub(crate) fn new(ck: &CookiePersist) -> CookieRt {
        let secs = |d: std::time::Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX);
        CookieRt {
            name: ck.name.clone(),
            mode: ck.mode,
            preserve: ck.preserve,
            indirect: ck.indirect,
            nocache: ck.nocache,
            domains: ck.domains.clone(),
            attrs: ck.attrs.clone(),
            postonly: ck.postonly,
            httponly: ck.httponly,
            secure: ck.secure,
            maxidle: ck.maxidle.map(secs),
            maxlife: ck.maxlife.map(secs),
        }
    }

    /// The valid persistence cookie in the request, if any: the server it names.
    pub(crate) fn request_cookie(&self, headers: &[Header<'_>], now: u32) -> Option<Req> {
        let name = self.name.as_bytes();
        let cookies = || headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"cookie"));
        match self.mode {
            CookieMode::Insert => {
                let value = cookies().find_map(|h| cookie::find_cookie(h.value, name))?;
                let p = cookie::parse_value(value);
                if p.server.is_empty() || cookie::expired(now, &p, self.maxidle, self.maxlife) {
                    return None;
                }
                Some(Req { server: p.server.to_vec(), first: p.first })
            }
            CookieMode::Rewrite => {
                let value = cookies().find_map(|h| cookie::find_cookie(h.value, name))?;
                (!value.is_empty()).then(|| Req { server: value.to_vec(), first: None })
            }
            CookieMode::Prefix => {
                let server = cookies().find_map(|h| cookie::prefix_server(h.value, name))?;
                (!server.is_empty()).then(|| Req { server: server.to_vec(), first: None })
            }
        }
    }

    /// Request rewrites: prefix removal (always, in prefix mode) and, with `indirect`, removal of
    /// the insert-mode cookie. One entry per request header; empty when nothing changes.
    pub(crate) fn request_rewrites(&self, headers: &[Header<'_>]) -> Vec<Rewrite> {
        let name = self.name.as_bytes();
        let strip = match self.mode {
            CookieMode::Insert => self.indirect,
            CookieMode::Prefix => true,
            CookieMode::Rewrite => false,
        };
        if !strip {
            return Vec::new();
        }
        let rewrites: Vec<Rewrite> = headers
            .iter()
            .map(|h| {
                if !h.name.eq_ignore_ascii_case(b"cookie") || cookie::find_cookie(h.value, name).is_none() {
                    return Rewrite::Keep;
                }
                match self.mode {
                    CookieMode::Prefix => match cookie::map_cookie_values(h.value, name, |v| {
                        v.iter().position(|&b| b == b'~').map(|i| v[i + 1..].to_vec())
                    }) {
                        Some(v) => Rewrite::Replace(v),
                        None => Rewrite::Keep,
                    },
                    _ => match cookie::strip_cookie(h.value, name) {
                        Some(v) => Rewrite::Replace(v),
                        None => Rewrite::Drop,
                    },
                }
            })
            .collect();
        if rewrites.iter().all(|r| matches!(r, Rewrite::Keep)) { Vec::new() } else { rewrites }
    }

    /// Insert mode: the `Set-Cookie` and `Cache-Control` to add for the server `server_id` that
    /// answered. `None` when the client already holds a valid cookie for that server, when the
    /// dates need no update, when the server sets the cookie itself under `preserve`, or when
    /// the mode is not insert. `post`: the request is a POST (`postonly`). An empty `server_id`
    /// is a server without a cookie value: the cookie is removed, as HAProxy does.
    pub(crate) fn response_headers(
        &self,
        req: Option<&Req>,
        server_id: &[u8],
        now: u32,
        headers: &[Header<'_>],
        post: bool,
    ) -> Option<Vec<(&'static [u8], Vec<u8>)>> {
        if self.mode != CookieMode::Insert || (self.postonly && !post) {
            return None;
        }
        let name = self.name.as_bytes();
        if self.preserve && headers.iter().any(|h| h.name.eq_ignore_ascii_case(b"set-cookie") && cookie::set_cookie_name(h.value) == name) {
            return None;
        }
        let attrs = Attrs {
            domains: &self.domains,
            extra: &self.attrs,
            httponly: self.httponly,
            secure: self.secure,
            maxidle: self.maxidle.is_some(),
            maxlife: self.maxlife.is_some(),
        };
        let Ok(server) = std::str::from_utf8(server_id) else { return None };
        if server.is_empty() {
            let removal = cookie::removal(&self.name, &attrs).into_bytes();
            return Some(vec![(&b"set-cookie"[..], removal)]);
        }
        let direct = req.is_some_and(|r| r.server == server_id);
        let first = req.and_then(|r| r.first);
        // Dates move forward with every visit under maxidle; under maxlife the first date is
        // set once, and removed when maxlife is no longer configured.
        let refresh = self.maxidle.is_some()
            || (self.maxlife.is_some() && first.is_none())
            || (self.maxlife.is_none() && first.is_some());
        if direct && !refresh {
            return None;
        }
        let mut out = vec![(&b"set-cookie"[..], cookie::set_cookie(&self.name, server, now, first, &attrs).into_bytes())];
        if self.nocache {
            out.push((&b"cache-control"[..], b"private".to_vec()));
        }
        Some(out)
    }

    /// Rewrite and prefix modes: the response with the server's own cookie rewritten (the
    /// whole header list, owned). `None` when nothing matches or in insert mode.
    pub(crate) fn rewrite_response(&self, headers: &[Header<'_>], server_id: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
        let name = self.name.as_bytes();
        let mode = self.mode;
        // A server without a cookie value leaves its cookie as it is, as HAProxy does.
        if mode == CookieMode::Insert || server_id.is_empty() {
            return None;
        }
        let mut changed = false;
        let out: Vec<(Vec<u8>, Vec<u8>)> = headers
            .iter()
            .map(|h| {
                let rewritten = h.name.eq_ignore_ascii_case(b"set-cookie").then(|| {
                    cookie::rewrite_set_cookie(h.value, name, |old| match mode {
                        CookieMode::Prefix => [server_id, b"~", old].concat(),
                        _ => server_id.to_vec(),
                    })
                });
                match rewritten.flatten() {
                    Some(v) => {
                        changed = true;
                        (h.name.to_vec(), v)
                    }
                    None => (h.name.to_vec(), h.value.to_vec()),
                }
            })
            .collect();
        changed.then_some(out)
    }
}

/// Applies request rewrites to the request headers. `rewrites` is empty (no change) or one
/// entry per header.
pub(crate) fn apply_rewrites<'a>(headers: &[Header<'a>], rewrites: &'a [Rewrite]) -> Vec<Header<'a>> {
    headers
        .iter()
        .enumerate()
        .filter_map(|(i, h)| match rewrites.get(i) {
            None | Some(Rewrite::Keep) => Some(*h),
            Some(Rewrite::Replace(v)) => Some(Header { name: h.name, value: v }),
            Some(Rewrite::Drop) => None,
        })
        .collect()
}
