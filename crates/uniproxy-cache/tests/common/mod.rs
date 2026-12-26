//! Shared helpers for the integration tests. Owned request and response builders
//! that create the borrowed views on each call.
#![allow(dead_code)]

pub mod on_disk;

use uniproxy_cache::{
    Cache, CacheConfig, CachedResponse, Lookup, RequestView, ResponseView, StoreTicket, Writer,
    format_http_date,
};

/// 2023-11-14T22:13:20Z. Every test clock starts here.
pub const NOW: u64 = 1_700_000_000;

pub fn cache(total: usize) -> Cache {
    Cache::new(CacheConfig::new(total)).expect("valid config")
}

pub fn cache_with(cfg: CacheConfig) -> Cache {
    Cache::new(cfg).expect("valid config")
}

pub fn date(secs: u64) -> String {
    format_http_date(secs)
}

#[derive(Clone, Debug)]
pub struct Req {
    pub method: &'static str,
    pub scheme: &'static str,
    pub host: &'static str,
    pub target: &'static str,
    pub scope: &'static str,
    pub http11: bool,
    pub has_body: bool,
    pub headers: Vec<(&'static str, String)>,
}

impl Req {
    pub fn get(host: &'static str, target: &'static str) -> Self {
        Self {
            method: "GET",
            scheme: "http",
            host,
            target,
            scope: "",
            http11: true,
            has_body: false,
            headers: Vec::new(),
        }
    }

    pub fn method(mut self, m: &'static str) -> Self {
        self.method = m;
        self
    }

    pub fn scheme(mut self, s: &'static str) -> Self {
        self.scheme = s;
        self
    }

    pub fn scope(mut self, s: &'static str) -> Self {
        self.scope = s;
        self
    }

    pub fn http10(mut self) -> Self {
        self.http11 = false;
        self
    }

    pub fn with_body(mut self) -> Self {
        self.has_body = true;
        self
    }

    pub fn h(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    fn pairs(&self) -> Vec<(&[u8], &[u8])> {
        self.headers
            .iter()
            .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
            .collect()
    }

    pub fn lookup(&self, c: &Cache, now: u64) -> Lookup {
        let pairs = self.pairs();
        let view = RequestView {
            method: self.method.as_bytes(),
            scheme: self.scheme.as_bytes(),
            host: self.host.as_bytes(),
            target: self.target.as_bytes(),
            scope: self.scope.as_bytes(),
            version_at_least_1_1: self.http11,
            has_body: self.has_body,
            headers: &pairs,
        };
        c.lookup(&view, now)
    }

    pub fn invalidate(&self, c: &Cache) -> usize {
        let pairs = self.pairs();
        let view = RequestView {
            method: self.method.as_bytes(),
            scheme: self.scheme.as_bytes(),
            host: self.host.as_bytes(),
            target: self.target.as_bytes(),
            scope: self.scope.as_bytes(),
            version_at_least_1_1: self.http11,
            has_body: self.has_body,
            headers: &pairs,
        };
        c.invalidate(&view)
    }
}

#[derive(Clone, Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
}

impl Resp {
    pub fn ok() -> Self {
        Self::status(200)
    }

    pub fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
        }
    }

    pub fn h(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    pub fn accept(&self, ticket: impl Into<Box<StoreTicket>>, now: u64) -> Option<Writer> {
        let pairs: Vec<(&[u8], &[u8])> = self
            .headers
            .iter()
            .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
            .collect();
        let view = ResponseView {
            status: self.status,
            headers: &pairs,
        };
        ticket.into().accept_head(&view, now)
    }
}

/// Miss, accept, write the whole body, finish. Returns whether the entry was stored.
/// Panics if the request is not a miss, because the test then means something else.
pub fn put(c: &Cache, req: &Req, resp: &Resp, body: &[u8], now: u64) -> bool {
    put_split(c, req, resp, body, now, now)
}

/// Like [`put`], but the response head is accepted at `accept_now` and the body finished
/// at `finish_now`.
pub fn put_split(
    c: &Cache,
    req: &Req,
    resp: &Resp,
    body: &[u8],
    accept_now: u64,
    finish_now: u64,
) -> bool {
    let ticket = expect_miss(req.lookup(c, accept_now));
    let Some(mut writer) = resp.accept(ticket, accept_now) else {
        return false;
    };
    assert!(
        writer.body(body),
        "body rejected by a writer that should accept it"
    );
    writer.finish(finish_now)
}

pub fn kind(l: &Lookup) -> &'static str {
    match l {
        Lookup::Hit(_) => "Hit",
        Lookup::NotModified(_) => "NotModified",
        Lookup::Miss(_) => "Miss",
        Lookup::OnDisk(_) => "OnDisk",
        Lookup::Bypass => "Bypass",
    }
}

pub fn expect_miss(l: Lookup) -> StoreTicket {
    match l {
        Lookup::Miss(t) => *t,
        other => panic!("expected Miss, got {}", kind(&other)),
    }
}

/// Stores what the server says to a request that has missed. Returns whether it was stored.
pub fn store(ticket: StoreTicket, resp: &Resp, body: &[u8], now: u64) -> bool {
    resp.accept(ticket, now).is_some_and(|mut writer| {
        writer.body(body);
        writer.finish(now)
    })
}

pub fn expect_hit(l: Lookup) -> CachedResponse {
    match l {
        Lookup::Hit(r) => r,
        other => panic!("expected Hit, got {}", kind(&other)),
    }
}

pub fn expect_304(l: Lookup) -> CachedResponse {
    match l {
        Lookup::NotModified(r) => r,
        other => panic!("expected NotModified, got {}", kind(&other)),
    }
}

pub fn header<'a>(r: &'a CachedResponse, name: &str) -> Option<&'a [u8]> {
    r.headers
        .iter()
        .find(|h| h.name == name.as_bytes())
        .map(|h| h.value.as_slice())
}

pub fn header_count(r: &CachedResponse, name: &str) -> usize {
    r.headers
        .iter()
        .filter(|h| h.name == name.as_bytes())
        .count()
}

pub fn age_of(r: &CachedResponse) -> u64 {
    let v = header(r, "age").expect("Age header present");
    std::str::from_utf8(v).unwrap().parse().unwrap()
}

pub fn body(r: &CachedResponse) -> &[u8] {
    r.body.as_deref().unwrap_or(&[])
}
