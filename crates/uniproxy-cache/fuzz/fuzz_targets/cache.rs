#![no_main]

//! Sequences of lookups, answers, body chunks, invalidations and clock ticks over two caches that
//! share one `Forgotten`, checked against a model: a list of the answers that were asked for.

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use uniproxy_cache::{Cache, CacheConfig, Forgotten, Lookup, RequestView, ResponseView, StoreTicket, Writer};

const RESOURCES: [(&[u8], &[u8], &[u8]); 4] = [
    (b"https", b"a.example", b"/x"),
    (b"https", b"a.example", b"/y"),
    (b"https", b"b.example", b"/x"),
    (b"http", b"a.example", b"/x"),
];
const SCOPES: [&[u8]; 2] = [b"s0", b"s1"];
/// Accept-Encoding of the request: none, then three codings that the cache tells apart.
const ENCODINGS: [Option<&[u8]>; 4] = [None, Some(b"gzip"), Some(b"br"), Some(b"identity")];

/// One response the cache was asked to store, as the model sees it.
struct Answer {
    resource: usize,
    scope: usize,
    /// The Accept-Encoding it was asked with, when its response had `Vary: accept-encoding`.
    vary: Option<usize>,
    /// How many invalidations had happened when its question came.
    ask: usize,
    stored_at: u64,
    max_age: u64,
    /// `false` for a response with `private`, `no-store` or `Set-Cookie`.
    cacheable: bool,
    /// Set when the cache gave up on the body. Such an answer is never stored.
    dead: bool,
    /// The bytes written so far; the first five are the answer's own id.
    body: Vec<u8>,
    stored: bool,
}

#[derive(Default)]
struct Model {
    answers: Vec<Answer>,
    /// Resource of each invalidation, in order.
    invalidations: Vec<usize>,
}

impl Model {
    /// Whether the resource was invalidated after `ask` (an invalidation number `i` is after `ask`
    /// when `i >= ask`).
    fn changed_since(&self, resource: usize, ask: usize) -> bool {
        self.invalidations[ask.min(self.invalidations.len())..].contains(&resource)
    }
}

struct Ticket {
    resource: usize,
    scope: usize,
    enc: usize,
    ask: usize,
    ticket: StoreTicket,
}

fn id_prefix(id: usize) -> [u8; 5] {
    let b = (id as u32).to_be_bytes();
    [b'A', b[0], b[1], b[2], b[3]]
}

fn request<'a>(resource: usize, scope: usize, headers: &'a [(&'a [u8], &'a [u8])]) -> RequestView<'a> {
    let (scheme, host, target) = RESOURCES[resource];
    RequestView {
        method: b"GET",
        scheme,
        host,
        target,
        scope: SCOPES[scope],
        version_at_least_1_1: true,
        has_body: false,
        headers,
    }
}

fn accept_headers(enc: usize) -> Vec<(&'static [u8], &'static [u8])> {
    ENCODINGS[enc].map(|v| vec![(&b"accept-encoding"[..], v)]).unwrap_or_default()
}

fuzz_target!(|data: &[u8]| {
    let forgotten = Arc::new(Forgotten::new());
    let cfg = {
        let total = 400 + usize::from(data.first().copied().unwrap_or(0)) * 16;
        let mut cfg = CacheConfig::new(total);
        cfg.max_object_size = (total / 4).max(1);
        cfg.process_vary = true;
        cfg.max_secondary_entries = 1 + usize::from(data.get(1).copied().unwrap_or(0) % 3);
        cfg
    };
    let caches = [
        Cache::sharing(cfg, Arc::clone(&forgotten)).expect("valid config"),
        Cache::sharing(cfg, Arc::clone(&forgotten)).expect("valid config"),
    ];
    let mut model = Model::default();
    let mut tickets: Vec<Ticket> = Vec::new();
    let mut writers: Vec<(usize, Writer)> = Vec::new();
    let mut now: u64 = 1_000_000;

    let mut bytes = data.get(2..).unwrap_or(&[]).iter().copied();
    let mut next = || bytes.next();
    while let Some(op) = next() {
        match op % 8 {
            // Lookup of a resource, in a scope, with an Accept-Encoding.
            0 | 1 => {
                let (Some(c), Some(r), Some(s), Some(e)) = (next(), next(), next(), next()) else { break };
                let resource = usize::from(r) % RESOURCES.len();
                let scope = usize::from(s) % SCOPES.len();
                let enc = usize::from(e) % ENCODINGS.len();
                let headers = accept_headers(enc);
                let req = request(resource, scope, &headers);
                match caches[usize::from(c) % 2].lookup(&req, now) {
                    Lookup::Hit(resp) => {
                        let body = resp.body.expect("a GET hit has a body");
                        assert!(body.len() >= 5 && body[0] == b'A', "a body that was never stored");
                        let id = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
                        let a = &model.answers[id];
                        assert!(a.stored, "answer {id} served before it was stored");
                        assert!(a.cacheable, "answer {id} was private, no-store or had Set-Cookie, and was served");
                        assert_eq!(a.resource, resource, "answer {id} served for another resource");
                        assert_eq!(a.scope, scope, "answer {id} served in another scope");
                        assert!(a.vary.is_none_or(|v| v == enc), "answer {id} served with another Accept-Encoding");
                        assert!(now < a.stored_at + a.max_age, "answer {id} served after its lifetime");
                        assert!(!model.changed_since(resource, a.ask), "answer {id} served after an invalidation of its resource");
                        assert_eq!(body.as_ref(), a.body.as_slice(), "answer {id} served with other bytes");
                    }
                    Lookup::NotModified(_) => panic!("304 for a request without validators"),
                    Lookup::OnDisk(_) => panic!("neither of the two has a disk"),
                    Lookup::Miss(ticket) => tickets.push(Ticket { resource, scope, enc, ask: model.invalidations.len(), ticket }),
                    Lookup::Bypass => {}
                }
            }
            // The origin answers a missed request: 200 with Cache-Control, maybe Vary, maybe Set-Cookie.
            2 => {
                let (Some(t), Some(flags), Some(m)) = (next(), next(), next()) else { break };
                if tickets.is_empty() {
                    continue;
                }
                let Ticket { resource, scope, enc, ask, ticket } = tickets.swap_remove(usize::from(t) % tickets.len());
                let max_age = 1 + u64::from(m % 4);
                let (private, no_store, set_cookie, vary) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0, flags & 8 != 0);
                let mut cache_control = format!("max-age={max_age}");
                if private {
                    cache_control.push_str(", private");
                }
                if no_store {
                    cache_control.push_str(", no-store");
                }
                let mut headers: Vec<(&[u8], &[u8])> = vec![(b"cache-control", cache_control.as_bytes())];
                if vary {
                    headers.push((b"vary", b"accept-encoding"));
                }
                if set_cookie {
                    headers.push((b"set-cookie", b"k=v"));
                }
                let answer = model.answers.len();
                let head = ResponseView { status: 200, headers: &headers };
                if let Some(mut writer) = ticket.accept_head(&head, now) {
                    model.answers.push(Answer {
                        resource,
                        scope,
                        vary: vary.then_some(enc),
                        ask,
                        stored_at: now,
                        max_age,
                        cacheable: !(private || no_store || set_cookie),
                        dead: false,
                        body: id_prefix(answer).to_vec(),
                        stored: false,
                    });
                    if !writer.body(&id_prefix(answer)) {
                        model.answers[answer].dead = true;
                    } else {
                        writers.push((answer, writer));
                    }
                }
            }
            // A body chunk for an open writer.
            3 | 4 => {
                let (Some(w), Some(n)) = (next(), next()) else { break };
                if writers.is_empty() {
                    continue;
                }
                let at = usize::from(w) % writers.len();
                let len = usize::from(n % 16);
                let chunk: Vec<u8> = (0..len).filter_map(|_| next()).collect();
                let (answer, writer) = &mut writers[at];
                let answer = *answer;
                if writer.body(&chunk) {
                    model.answers[answer].body.extend_from_slice(&chunk);
                } else {
                    model.answers[answer].dead = true;
                    writers.swap_remove(at);
                }
            }
            // The writer is finished: it stores the answer if it may.
            5 => {
                let Some(w) = next() else { break };
                if writers.is_empty() {
                    continue;
                }
                let (answer, writer) = writers.swap_remove(usize::from(w) % writers.len());
                if writer.finish(now) {
                    assert!(!model.answers[answer].dead, "a dead answer was stored");
                    model.answers[answer].stored = true;
                }
            }
            // An unsafe request changes a resource: it is forgotten in both caches.
            6 => {
                let (Some(c), Some(r), Some(s)) = (next(), next(), next()) else { break };
                let resource = usize::from(r) % RESOURCES.len();
                let headers: Vec<(&[u8], &[u8])> = Vec::new();
                let req = request(resource, usize::from(s) % SCOPES.len(), &headers);
                caches[usize::from(c) % 2].invalidate(&req);
                model.invalidations.push(resource);
            }
            // The clock moves on.
            _ => now += u64::from(next().unwrap_or(0) % 3),
        }

        for cache in &caches {
            let stats = cache.stats();
            assert!(stats.bytes <= cfg.total_max_size, "{} bytes in a cache of {}", stats.bytes, cfg.total_max_size);
            assert!(stats.reserved_bytes <= stats.bytes, "reserved bytes are part of the bytes");
        }
    }
});
