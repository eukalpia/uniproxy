//! What a request with an unsafe method may have changed, for the cache of its site (RFC 9111 4.4): the page that it asked
//! for, and those that the answer names. Clients know a page by the address that they use. An answer is stored under the
//! one that its server is asked for, which a route may have written (`headers.set.Host`); so the page goes under each name
//! that it may have on this site.

use std::borrow::Cow;

use uniproxy_cache::{Cache, RequestView};
use uniproxy_h1::Header;

use super::admission::host_without_port;
use super::plan::CacheKey;
use crate::head;

pub(crate) struct Purge {
    key: CacheKey,
    /// What this address is called, with the port if it is not the usual one: by the server, by a rule of the site, by the
    /// client, and by a proxy before us.
    names: [Vec<u8>; 4],
}

impl Purge {
    pub(super) fn of(key: CacheKey, names: [&[u8]; 4]) -> Purge {
        let https = key.scheme == b"https";
        Purge { names: names.map(|name| authority(name, https)), key }
    }

    /// Forgets it. `hosts`: the other names that routes of the site give their servers. `answer`: the fields of the
    /// answer.
    pub(crate) fn forget(&self, cache: &Cache, hosts: &[Vec<u8>], answer: &[Header<'_>]) {
        let named = answer.iter().filter(|h| h.name.eq_ignore_ascii_case(b"location") || h.name.eq_ignore_ascii_case(b"content-location"));
        let targets = named.filter_map(|h| self.target_here(h.value));
        let mut all: Vec<&[u8]> = self.names.iter().map(|name| host_without_port(name)).chain(hosts.iter().map(Vec::as_slice)).collect();
        // (Most sites have one name for all of these.)
        all.sort_unstable();
        all.dedup();
        for target in std::iter::once(Cow::Borrowed(&self.key.target[..])).chain(targets) {
            for host in &all {
                cache.invalidate(&self.view(host, &target));
            }
        }
    }

    fn view<'a>(&'a self, host: &'a [u8], target: &'a [u8]) -> RequestView<'a> {
        RequestView { method: b"GET", scheme: &self.key.scheme, host, target, scope: &self.key.scope, version_at_least_1_1: true, has_body: false, headers: &[] }
    }

    /// The origin-form target of a `Location` or `Content-Location` value when it shares this
    /// request's origin (RFC 9111 4.4); `None` for another origin or an unresolvable reference.
    fn target_here<'a>(&self, raw: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        let clean = raw.trim_ascii().split(|&b| b == b'#').next().unwrap_or(b"");
        if clean.is_empty() {
            return None;
        }
        let is_here = |name: &[u8]| self.names.contains(&authority(name, self.key.scheme == b"https"));
        if let Some(rest) = clean.strip_prefix(b"//") {
            let end = rest.iter().position(|&b| b == b'/' || b == b'?').unwrap_or(rest.len());
            return is_here(&rest[..end]).then(|| origin_of(&rest[end..]));
        }
        if clean.starts_with(b"/") {
            return Some(Cow::Borrowed(clean));
        }
        if let (Some(name), origin) = head::split_target(clean) {
            let scheme = clean.split(|&b| b == b':').next()?;
            return (scheme.eq_ignore_ascii_case(&self.key.scheme) && is_here(name)).then_some(origin);
        }
        None
    }
}

/// Small letters, and without the port that the scheme has anyway.
fn authority(host: &[u8], https: bool) -> Vec<u8> {
    let mut out = host.to_ascii_lowercase();
    let default_port: &[u8] = if https { b":443" } else { b":80" };
    if let Some(stripped) = out.strip_suffix(default_port)
        && host_without_port(&out) == stripped
    {
        out.truncate(stripped.len());
    }
    out
}

fn origin_of(path: &[u8]) -> Cow<'_, [u8]> {
    if path.is_empty() {
        Cow::Borrowed(&b"/"[..])
    } else if path[0] == b'?' {
        Cow::Owned([b"/", path].concat())
    } else {
        Cow::Borrowed(path)
    }
}
