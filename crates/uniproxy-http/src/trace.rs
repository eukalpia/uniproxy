//! The part of a request in a trace (`tracing`): a span of the server for the request, one of the
//! client for every attempt at a server, and the `traceparent` that the servers get.
//!
//! Without `tracing` nothing here exists. A request that is not sampled has its ids and its
//! `traceparent`, and no spans.

use std::cell::Cell;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uniproxy_addr::Addr;
use uniproxy_config::Config;
use uniproxy_config::model::{TraceUse, TrustParent};
use uniproxy_core::traces::Exporter;
use uniproxy_h1::{Method, Request, Version};
use uniproxy_route::Router;
use uniproxy_rt as rt;
use uniproxy_trace::context::{self, hex_into, parse_traceparent, traceparent};
use uniproxy_trace::{Kind, Ratio, Span, Value, cut, ids};

use crate::client_conn::{ClientConn, Speaks};
use crate::exchange::Exchange;
use crate::head::{method_bytes, split_target};
use crate::timeline::Arrival;

/// What is kept of a text for an attribute.
const MOST_PATH: usize = 2048;
const MOST_NAME: usize = 256;
const MOST_STATE: usize = 512;

/// What the process has for `tracing`.
pub(crate) struct Tracer {
    exporter: Arc<Exporter>,
    trust: TrustParent,
    /// By site and by route: the share that is recorded; `None` is `off`.
    sites: Vec<Option<Ratio>>,
    routes: Vec<Option<Ratio>>,
    /// By site: the largest share of the site and of its routes; `None`: all of them are off.
    most: Vec<Option<Ratio>>,
}

impl Tracer {
    /// `None` without a `tracing` block.
    pub(crate) fn of(config: &Config, router: &Router, base_dir: Option<&Path>) -> Result<Option<Tracer>, String> {
        let Some(tracing) = &config.tracing else { return Ok(None) };
        let of = |own: Option<TraceUse>, otherwise: Option<Ratio>| match own {
            None => otherwise,
            Some(TraceUse::Off) => None,
            Some(TraceUse::Sample(share)) => Some(Ratio::millionths(share)),
        };
        let all = Some(Ratio::millionths(tracing.sample));
        let sites: Vec<Option<Ratio>> = config.sites.iter().map(|s| of(s.tracing, all)).collect();
        let mut most = sites.clone();
        let routes = router
            .route_ids()
            .map(|id| {
                let site = router.site_of(id).index();
                let own = of(router.route_config(id).tracing, sites[site]);
                most[site] = most[site].max(own);
                own
            })
            .collect();
        let exporter = Arc::new(Exporter::start(tracing, base_dir)?);
        Ok(Some(Tracer { exporter, trust: tracing.trust_parent, sites, routes, most }))
    }

    /// The share for a request at `site`, and at `route` once it has one; `None`: it is not traced
    /// there.
    fn share(&self, site: usize, route: Option<usize>) -> Option<Ratio> {
        match route {
            Some(route) => self.routes[route],
            None => self.sites[site],
        }
    }

    pub(crate) fn exporter(&self) -> &Exporter {
        &self.exporter
    }
}

/// What the client asked, as far as the spans say it: copied only for a request that may be
/// sampled. Neither the query nor any field but `Host` is in it.
struct Asked {
    method: &'static str,
    path: String,
    host: String,
    port: u16,
    https: bool,
    version: &'static str,
}

/// The trace context of one request.
pub(crate) struct Traced {
    site: usize,
    trace_id: [u8; 16],
    /// That of the span of this request.
    span_id: [u8; 8],
    parent: Option<[u8; 8]>,
    /// The `tracestate` that came with a parent that is taken.
    state: Option<Vec<u8>>,
    /// What the parent has decided, if its word counts.
    follow: Option<bool>,
    /// The draw of this proxy otherwise.
    roll: u32,
    ids: [u8; 48],
    asked: Option<Box<Asked>>,
    /// Attempts at servers so far.
    attempts: Cell<u32>,
}

impl Traced {
    /// Of a request with the fields of `req` that came to `site`. `trusted`: its connection is
    /// that of a trusted proxy. `None`: the site traces nothing.
    pub(crate) fn begin(tracer: &Tracer, site: usize, req: &Request<'_, '_>, conn: &ClientConn, trusted: bool) -> Option<Traced> {
        let most = tracer.most[site]?;
        let of = |name: &'static str| req.headers.iter().filter(move |h| h.name.eq_ignore_ascii_case(name.as_bytes())).map(|h| h.value);
        let parent = match tracer.trust {
            TrustParent::Never => None,
            TrustParent::Trusted | TrustParent::Always => {
                let mut all = of("traceparent");
                // Two of them say nothing.
                match (all.next(), all.next()) {
                    (Some(one), None) => parse_traceparent(one.trim_ascii()),
                    _ => None,
                }
            }
        };
        let follow = parent.filter(|_| trusted || tracer.trust == TrustParent::Always).map(|p| p.sampled());
        let trace_id = parent.map_or_else(ids::trace_id, |p| p.trace_id);
        let span_id = ids::span_id();
        let mut text = [0; 48];
        hex_into(&trace_id, &mut text[..32]);
        hex_into(&span_id, &mut text[32..]);
        let roll = ids::roll();
        let asked = follow.unwrap_or_else(|| most.takes(roll)).then(|| Box::new(Asked::of(req, conn)));
        Some(Traced {
            site,
            trace_id,
            span_id,
            parent: parent.map(|p| p.span_id),
            state: parent.and_then(|_| context::tracestate(of("tracestate"))),
            follow,
            roll,
            ids: text,
            asked,
            attempts: Cell::new(0),
        })
    }

    /// The trace id in hex (`trace_id`).
    pub(crate) fn trace_hex(&self) -> &[u8] {
        &self.ids[..32]
    }

    /// The id of the span of the request in hex (`span_id`).
    pub(crate) fn span_hex(&self) -> &[u8] {
        &self.ids[32..]
    }

    fn sampled(&self, share: Ratio) -> bool {
        self.follow.unwrap_or_else(|| share.takes(self.roll))
    }

    /// Whether the fields of the client are replaced by ours for what goes to `route`.
    pub(crate) fn takes_part(&self, tracer: &Tracer, route: Option<usize>) -> bool {
        tracer.share(self.site, route).is_some()
    }

    fn fields(&self, span_id: &[u8; 8], sampled: bool) -> Fields {
        Fields { parent: traceparent(&self.trace_id, span_id, sampled), state: self.state.clone() }
    }

    /// The fields for a question of the proxy itself about this request: its parent is the request.
    pub(crate) fn question(&self, tracer: &Tracer) -> Option<Fields> {
        let share = tracer.share(self.site, None)?;
        Some(self.fields(&self.span_id, self.sampled(share)))
    }

    /// Begins an attempt at the server at `addr`. `None`: the route is not traced.
    pub(crate) fn attempt(&self, tracer: &Tracer, route: usize, addr: Addr) -> Option<Attempt> {
        let share = tracer.share(self.site, Some(route))?;
        let before = self.attempts.replace(self.attempts.get().saturating_add(1));
        let sampled = self.sampled(share);
        // Nobody records it: the id only has to be one that the server has not seen.
        let span_id = ids::span_id();
        let span = sampled.then(|| {
            let mut attributes = Vec::with_capacity(10);
            let method = self.asked.as_ref().map_or("_OTHER", |a| a.method);
            attributes.push(("http.request.method", text(method)));
            address_of(addr, &mut attributes);
            if before > 0 {
                attributes.push(("http.request.resend_count", Value::Int(i64::from(before))));
            }
            let start = rt::now();
            let span = Span {
                trace_id: self.trace_id,
                span_id,
                parent: Some(self.span_id),
                remote_parent: false,
                flags: context::SAMPLED,
                trace_state: self.trace_state(),
                name: method.to_owned(),
                kind: Kind::Client,
                start: 0,
                end: 0,
                attributes,
                failed: false,
            };
            Box::new((tracer.exporter.clone(), span, start))
        });
        Some(Attempt { fields: self.fields(&span_id, sampled), span, status: Cell::new(0), error: Cell::new(None), described: Cell::new(None) })
    }

    fn trace_state(&self) -> Option<String> {
        let state = self.state.as_ref().filter(|s| s.len() <= MOST_STATE)?;
        String::from_utf8(state.clone()).ok()
    }

    /// The span of the request, which is over: sent to the collector if it is sampled.
    pub(crate) fn finished(&self, tracer: &Tracer, route: Option<usize>, route_name: Option<&str>, conn: &ClientConn, ex: &Exchange, came: &Arrival) {
        let Some(share) = tracer.share(self.site, route) else { return };
        let Some(asked) = self.asked.as_ref().filter(|_| self.sampled(share)) else { return };
        let mut attributes = Vec::with_capacity(12);
        attributes.push(("http.request.method", text(asked.method)));
        attributes.push(("url.scheme", text(if asked.https { "https" } else { "http" })));
        attributes.push(("url.path", Value::Str(asked.path.clone())));
        if !asked.host.is_empty() {
            attributes.push(("server.address", Value::Str(asked.host.clone())));
            attributes.push(("server.port", Value::Int(i64::from(asked.port))));
        }
        if let Some(ip) = conn.peer.ip() {
            attributes.push(("client.address", Value::Str(ip.to_string())));
        }
        attributes.push(("network.protocol.version", text(asked.version)));
        let mut name = asked.method.to_owned();
        if let Some(route) = route_name {
            let route = cut(route.as_bytes(), MOST_NAME);
            name = format!("{name} {route}");
            attributes.push(("http.route", Value::Str(route)));
        }
        if ex.status != 0 {
            attributes.push(("http.response.status_code", Value::Int(i64::from(ex.status))));
        }
        let failed = match ex.status {
            500.. => Some(ex.status.to_string()),
            // Nothing was answered, and not because a client left.
            0 if !ex.left_early() && !ex.term.starts_with(['C', 'c', '-', 'L']) => Some(ex.term.to_owned()),
            _ => None,
        };
        if let Some(why) = &failed {
            attributes.push(("error.type", Value::Str(why.clone())));
        }
        let (start, end) = wall_clock(came.began, Instant::now());
        tracer.exporter.push(Span {
            trace_id: self.trace_id,
            span_id: self.span_id,
            parent: self.parent,
            remote_parent: self.parent.is_some(),
            flags: context::SAMPLED,
            trace_state: self.trace_state(),
            name,
            kind: Kind::Server,
            start,
            end,
            attributes,
            failed: failed.is_some(),
        });
    }
}

impl Asked {
    fn of(req: &Request<'_, '_>, conn: &ClientConn) -> Asked {
        let (authority, origin) = split_target(req.target);
        let host = authority.or_else(|| req.headers.iter().find(|h| h.name.eq_ignore_ascii_case(b"host")).map(|h| h.value)).unwrap_or(b"");
        let https = conn.https();
        let (host, port) = host_and_port(host);
        Asked {
            method: known_method(&req.method),
            path: path_of(&origin),
            host: cut(host, MOST_NAME),
            port: port.unwrap_or(if https { 443 } else { 80 }),
            https,
            version: match conn.speaks {
                Speaks::Http2 => "2",
                Speaks::Http3 => "3",
                _ if req.version == Version::Http10 => "1.0",
                _ => "1.1",
            },
        }
    }
}

fn text(s: &str) -> Value {
    Value::Str(s.to_owned())
}

/// The path without the query, which holds secrets.
fn path_of(origin: &[u8]) -> String {
    let end = origin.iter().position(|&b| b == b'?' || b == b'#').unwrap_or(origin.len());
    cut(&origin[..end], MOST_PATH)
}

/// A method of the registry, or `_OTHER` as the conventions say.
fn known_method(method: &Method<'_>) -> &'static str {
    match method_bytes(method) {
        b"GET" => "GET",
        b"HEAD" => "HEAD",
        b"POST" => "POST",
        b"PUT" => "PUT",
        b"DELETE" => "DELETE",
        b"CONNECT" => "CONNECT",
        b"OPTIONS" => "OPTIONS",
        b"TRACE" => "TRACE",
        b"PATCH" => "PATCH",
        _ => "_OTHER",
    }
}

fn host_and_port(host: &[u8]) -> (&[u8], Option<u16>) {
    let colon = match host.iter().rposition(|&b| b == b':') {
        Some(at) if !host[at..].contains(&b']') => at,
        _ => return (unbracketed(host), None),
    };
    let port = std::str::from_utf8(&host[colon + 1..]).ok().and_then(|p| p.parse().ok());
    (unbracketed(&host[..colon]), port)
}

fn unbracketed(host: &[u8]) -> &[u8] {
    host.strip_prefix(b"[").and_then(|h| h.strip_suffix(b"]")).unwrap_or(host)
}

fn address_of(addr: Addr, attributes: &mut Vec<(&'static str, Value)>) {
    match addr.inet() {
        Some(a) => {
            attributes.push(("server.address", Value::Str(a.ip().to_string())));
            attributes.push(("server.port", Value::Int(i64::from(a.port()))));
        }
        None => attributes.push(("server.address", Value::Str(cut(addr.to_string().as_bytes(), MOST_NAME)))),
    }
}

/// The nanoseconds since 1970 of `from` and `to`, which is now.
fn wall_clock(from: Instant, to: Instant) -> (u64, u64) {
    let nanos = |d: Duration| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    let end = nanos(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default());
    (end.saturating_sub(nanos(to.saturating_duration_since(from))), end)
}

/// `traceparent` and `tracestate` of what goes to a server.
pub(crate) struct Fields {
    parent: [u8; 55],
    state: Option<Vec<u8>>,
}

impl Fields {
    /// Writes them into the head of `request`, unless a rule has written its own `traceparent`
    /// there: those of the client are not in it.
    pub(crate) fn write(&self, request: &mut Vec<u8>) {
        let Some(end) = memchr::memmem::find(request, b"\r\n\r\n") else { return };
        let ruled = request[..end].split(|&b| b == b'\n').skip(1).any(|line| line.len() > 11 && line[..12].eq_ignore_ascii_case(b"traceparent:"));
        if ruled {
            return;
        }
        let mut lines = Vec::with_capacity(96);
        lines.extend_from_slice(b"traceparent: ");
        lines.extend_from_slice(&self.parent);
        lines.extend_from_slice(b"\r\n");
        if let Some(state) = &self.state {
            lines.extend_from_slice(b"tracestate: ");
            lines.extend_from_slice(state);
            lines.extend_from_slice(b"\r\n");
        }
        request.splice(end + 2..end + 2, lines);
    }
}

/// What was sent in an attempt.
struct Described {
    path: String,
    https: bool,
    version: &'static str,
}

/// One attempt at a server. Its span, if it has one, ends when this is dropped.
pub(crate) struct Attempt {
    pub(crate) fields: Fields,
    span: Option<Box<(Arc<Exporter>, Span, Instant)>>,
    status: Cell<u16>,
    error: Cell<Option<&'static str>>,
    described: Cell<Option<Box<Described>>>,
}

impl Attempt {
    /// What is sent: the request head, and over what.
    pub(crate) fn sends(&self, head: &[u8], https: bool, http2: bool) {
        if self.span.is_none() {
            return;
        }
        let line = head.split(|&b| b == b'\r').next().unwrap_or_default();
        let target = line.split(|&b| b == b' ').nth(1).unwrap_or_default();
        let path = path_of(&split_target(target).1);
        self.described.set(Some(Box::new(Described { path, https, version: if http2 { "2" } else { "1.1" } })));
    }

    /// The server has answered with `status`.
    pub(crate) fn answered(&self, status: u16) {
        self.status.set(status);
    }

    /// The attempt has failed for this reason, unless it has one already.
    pub(crate) fn failed(&self, why: &'static str) {
        if self.error.get().is_none() {
            self.error.set(Some(why));
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let Some(span) = self.span.take() else { return };
        let (exporter, mut span, began) = *span;
        if let Some(described) = self.described.take() {
            let Described { path, https, version } = *described;
            span.attributes.push(("url.scheme", text(if https { "https" } else { "http" })));
            span.attributes.push(("url.path", Value::Str(path)));
            span.attributes.push(("network.protocol.version", text(version)));
        }
        let status = self.status.get();
        if status != 0 {
            span.attributes.push(("http.response.status_code", Value::Int(i64::from(status))));
        }
        let why = match self.error.get() {
            Some(why) => Some(why.to_owned()),
            None if status >= 400 => Some(status.to_string()),
            // It was given up before anything said how it went.
            None if status == 0 => Some("cancelled".to_owned()),
            None => None,
        };
        if let Some(why) = why {
            span.attributes.push(("error.type", Value::Str(why)));
            span.failed = true;
        }
        (span.start, span.end) = wall_clock(began, Instant::now());
        exporter.push(span);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_and_its_port() {
        for (host, name, port) in [
            (&b"a.test"[..], &b"a.test"[..], None),
            (b"a.test:8443", b"a.test", Some(8443)),
            (b"[::1]", b"::1", None),
            (b"[::1]:80", b"::1", Some(80)),
            (b"a.test:99999", b"a.test", None),
            (b"", b"", None),
        ] {
            assert_eq!(host_and_port(host), (name, port));
        }
    }

    #[test]
    fn the_query_is_not_part_of_the_path() {
        assert_eq!(path_of(b"/a?token=secret"), "/a");
        assert_eq!(path_of(b"/a#x?y"), "/a");
        assert_eq!(path_of(&[b'/'; 5000]).len(), MOST_PATH);
    }
}
