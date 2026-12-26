//! Sequences of lookups, answers, body chunks, renewals, invalidations and clock ticks over two caches that share what they
//! forget and what they fetch, checked against a model: a list of the answers that were asked for.
//!
//! The fuzz target `cache` runs this with what the fuzzer finds, and a test with random bytes.

use std::sync::Arc;
use std::task::{Poll, Waker};

use uniproxy_cache::{Cache, CacheConfig, Flights, Forgotten, Got, Heard, Lead, Lookup, RequestView, ResponseView, Seat, Stale, StoreTicket, Use, Writer};

const RESOURCES: [(&[u8], &[u8], &[u8]); 4] = [
    (b"https", b"a.example", b"/x"),
    (b"https", b"a.example", b"/y"),
    (b"https", b"b.example", b"/x"),
    (b"http", b"a.example", b"/x"),
];
const SCOPES: [&[u8]; 2] = [b"s0", b"s1"];
/// Accept-Encoding of the request: none, then three codings that the cache tells apart.
const ENCODINGS: [Option<&[u8]>; 4] = [None, Some(b"gzip"), Some(b"br"), Some(b"identity")];

/// What is asked for, and how many invalidations had happened when the question came.
#[derive(Clone, Copy)]
struct Question {
    resource: usize,
    scope: usize,
    enc: usize,
    ask: usize,
}

/// One response the cache was asked to store, as the model sees it.
struct Answer {
    /// The one that it was asked with. Its `enc` counts if the response had `Vary: accept-encoding`.
    of: Question,
    varies: bool,
    /// The cache that it was stored in.
    cache: usize,
    /// Until when it may be given as a fresh one, instead of an error, and while it is renewed. (Of an answer that was
    /// renewed the longest times count: whether a cache still had it to renew is not modelled.)
    fresh_until: u64,
    error_until: u64,
    updating_until: u64,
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
    /// Whether the resource was invalidated between two moments (an invalidation number `i` is after `ask`
    /// when `i >= ask`).
    fn changed_between(&self, resource: usize, ask: usize, then: usize) -> bool {
        self.invalidations[ask.min(then)..then].contains(&resource)
    }

    fn changed_since(&self, resource: usize, ask: usize) -> bool {
        self.changed_between(resource, ask, self.invalidations.len())
    }

    /// The answer that `body` is of, which a cache gives to the question `q`.
    fn given(&self, body: &[u8], q: Question, how: &str) -> usize {
        assert!(body.len() >= 5 && body[0] == b'A', "a body that was never stored");
        let id = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        let a = &self.answers[id];
        assert!(a.cacheable, "{how}: answer {id} was private, no-store or had Set-Cookie");
        assert_eq!((a.of.resource, a.of.scope), (q.resource, q.scope), "{how}: answer {id} is for another resource or scope");
        assert!(!a.varies || a.of.enc == q.enc, "{how}: answer {id} is for another Accept-Encoding");
        id
    }

    /// The same for one that was stored in `cache`, all of it.
    fn stored(&self, body: &[u8], q: Question, cache: usize, how: &str) -> usize {
        let id = self.given(body, q, how);
        let a = &self.answers[id];
        assert!(a.stored && a.cache == cache, "{how}: answer {id} was not stored here");
        assert_eq!(body, a.body.as_slice(), "{how}: answer {id} with other bytes");
        id
    }
}

struct Ticket {
    of: Question,
    cache: usize,
    ticket: Box<StoreTicket>,
    /// Others wait for the answer to it.
    lead: Option<Lead>,
}

/// Somebody who waits for an answer, and what he has read of it.
struct Waiter {
    of: Question,
    ticket: Box<StoreTicket>,
    seat: Seat,
    read: Vec<u8>,
}

fn id_prefix(id: usize) -> [u8; 5] {
    let b = (id as u32).to_be_bytes();
    [b'A', b[0], b[1], b[2], b[3]]
}

fn request<'a>(resource: usize, scope: usize, headers: &'a [(&'a [u8], &'a [u8])]) -> RequestView<'a> {
    let (scheme, host, target) = RESOURCES[resource];
    RequestView { method: b"GET", scheme, host, target, scope: SCOPES[scope], version_at_least_1_1: true, has_body: false, headers }
}

fn accept_headers(enc: usize) -> Vec<(&'static [u8], &'static [u8])> {
    ENCODINGS[enc].map(|v| vec![(&b"accept-encoding"[..], v)]).unwrap_or_default()
}

/// What an answer says of itself.
struct Says {
    cache_control: String,
    fields: Vec<(&'static [u8], &'static [u8])>,
    cacheable: bool,
    varies: bool,
    max_age: u64,
    /// Seconds after its freshness.
    if_error: u64,
    updating: u64,
}

impl Says {
    fn of(flags: u8, m: u8, stale: &Stale) -> Says {
        let (private, no_store, set_cookie, varies, strict, own) = (flags & 1 != 0, flags & 2 != 0, flags & 4 != 0, flags & 8 != 0, flags & 16 != 0, flags & 32 != 0);
        let (max_age, told) = (1 + u64::from(m % 4), u64::from(m / 4 % 8));
        let mut cache_control = format!("max-age={max_age}");
        for (is, what) in [(private, ", private"), (no_store, ", no-store"), (strict, ", must-revalidate")] {
            cache_control.push_str(if is { what } else { "" });
        }
        if own {
            cache_control.push_str(&format!(", stale-if-error={told}, stale-while-revalidate={told}"));
        }
        let mut fields: Vec<(&[u8], &[u8])> = Vec::new();
        if varies {
            fields.push((b"vary", b"accept-encoding"));
        }
        if set_cookie {
            fields.push((b"set-cookie", b"k=v"));
        }
        let window = |of_operator: u64| match (strict || !stale.on, own) {
            (true, _) => 0,
            (false, true) => told.min(stale.most),
            (false, false) => of_operator,
        };
        Says { cache_control, fields, cacheable: !(private || no_store || set_cookie), varies, max_age, if_error: window(stale.if_error), updating: window(stale.while_revalidate) }
    }

    fn fields(&self) -> Vec<(&[u8], &[u8])> {
        let mut fields: Vec<(&[u8], &[u8])> = self.fields.clone();
        fields.push((b"cache-control", self.cache_control.as_bytes()));
        fields
    }
}

pub fn run(data: &[u8]) {
    let at = |n: usize| data.get(n).copied().unwrap_or(0);
    let cfg = {
        let total = 400 + usize::from(at(0)) * 16;
        let mut cfg = CacheConfig::new(total);
        cfg.max_object_size = (total / 4).max(1);
        cfg.process_vary = true;
        cfg.max_secondary_entries = 1 + usize::from(at(1) % 3);
        cfg.coalesce = at(1) & 4 != 0;
        cfg.stale = Stale { on: at(1) & 8 != 0, if_error: u64::from(at(2) % 8), while_revalidate: u64::from(at(2) / 8 % 8), most: 5 };
        cfg.keep = u64::from(at(2) / 64) * 3;
        cfg
    };
    let (forgotten, flights) = (Arc::new(Forgotten::new()), Arc::new(Flights::default()));
    let caches = [(); 2].map(|()| Cache::with(cfg, forgotten.clone(), None, flights.clone()).expect("valid config"));
    let mut model = Model::default();
    let mut tickets: Vec<Ticket> = Vec::new();
    let mut writers: Vec<(usize, Writer)> = Vec::new();
    let mut waiters: Vec<Waiter> = Vec::new();
    let mut now: u64 = 1_000_000;

    let mut bytes = data.get(3..).unwrap_or(&[]).iter().copied();
    let mut next = || bytes.next();
    while let Some(op) = next() {
        match op % 12 {
            // Lookup of a resource, in a scope, with an Accept-Encoding.
            0 | 1 => {
                let (Some(c), Some(r), Some(s), Some(e)) = (next(), next(), next(), next()) else { break };
                let cache = usize::from(c) % 2;
                let of = Question { resource: usize::from(r) % RESOURCES.len(), scope: usize::from(s) % SCOPES.len(), enc: usize::from(e) % ENCODINGS.len(), ask: model.invalidations.len() };
                let headers = accept_headers(of.enc);
                match caches[cache].lookup(&request(of.resource, of.scope, &headers), now) {
                    Lookup::Hit(resp) => {
                        let id = model.stored(&resp.body.expect("a GET hit has a body"), of, cache, "a hit");
                        let a = &model.answers[id];
                        assert!(now < a.fresh_until, "answer {id} served after its lifetime");
                        assert!(!model.changed_since(of.resource, a.of.ask), "answer {id} served after an invalidation of its resource");
                    }
                    Lookup::NotModified(_) => panic!("304 for a request without validators"),
                    Lookup::OnDisk(_) => panic!("neither of the two has a disk"),
                    Lookup::Miss(ticket) => {
                        if let Some(old) = ticket.serve_old(now) {
                            let id = model.stored(&old.head.body.expect("a GET gets a body"), of, cache, "an old one");
                            assert!(!model.changed_since(of.resource, model.answers[id].of.ask), "answer {id} was found after an invalidation");
                        }
                        tickets.push(Ticket { of, cache, ticket, lead: None });
                    }
                    Lookup::Bypass => {}
                }
            }
            // The origin answers a missed request: 200 with Cache-Control, maybe Vary, maybe Set-Cookie.
            2 => {
                let (Some(t), Some(flags), Some(m)) = (next(), next(), next()) else { break };
                if tickets.is_empty() {
                    continue;
                }
                let Ticket { of, cache, ticket, lead } = tickets.swap_remove(usize::from(t) % tickets.len());
                let says = Says::of(flags, m, &cfg.stale);
                let id = model.answers.len();
                // (Each answer is another version.)
                let etag = format!("\"{id}\"");
                let mut fields = says.fields();
                fields.push((b"etag", etag.as_bytes()));
                let head = ResponseView { status: 200, headers: &fields };
                let accepted = match lead {
                    None => ticket.accept_head(&head, now),
                    Some(lead) => ticket.accept_for_all(&head, now, lead).map_err(|refused| refused.lead.unshared(refused.lasts, now)).ok(),
                };
                if let Some(mut writer) = accepted {
                    let fresh_until = now + says.max_age;
                    model.answers.push(Answer {
                        of,
                        varies: says.varies,
                        cache,
                        fresh_until,
                        error_until: fresh_until + says.if_error,
                        updating_until: fresh_until + says.updating,
                        cacheable: says.cacheable,
                        dead: false,
                        body: id_prefix(id).to_vec(),
                        stored: false,
                    });
                    if writer.body(&id_prefix(id)) {
                        writers.push((id, writer));
                    } else {
                        model.answers[id].dead = true;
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
                let chunk: Vec<u8> = (0..usize::from(n % 16)).filter_map(|_| next()).collect();
                let (id, writer) = &mut writers[at];
                let id = *id;
                if writer.body(&chunk) {
                    model.answers[id].body.extend_from_slice(&chunk);
                } else {
                    model.answers[id].dead = true;
                    writers.swap_remove(at);
                }
            }
            // The writer is finished: it stores the answer if it may.
            5 => {
                let Some(w) = next() else { break };
                if writers.is_empty() {
                    continue;
                }
                let (id, writer) = writers.swap_remove(usize::from(w) % writers.len());
                if writer.finish(now) {
                    assert!(!model.answers[id].dead, "a dead answer was stored");
                    model.answers[id].stored = true;
                }
            }
            // An unsafe request changes a resource: it is forgotten in both caches.
            6 => {
                let (Some(c), Some(r), Some(s)) = (next(), next(), next()) else { break };
                let resource = usize::from(r) % RESOURCES.len();
                caches[usize::from(c) % 2].invalidate(&request(resource, usize::from(s) % SCOPES.len(), &[]));
                model.invalidations.push(resource);
            }
            // The server has no answer, or takes its time: an old one is given, if it may be.
            7 => {
                let Some(t) = next() else { break };
                if tickets.is_empty() {
                    continue;
                }
                let Ticket { of, cache, ticket, .. } = &tickets[usize::from(t) % tickets.len()];
                for how in [Use::Error, Use::Updating] {
                    if !ticket.old_is_good(how, now) {
                        continue;
                    }
                    let id = model.stored(&ticket.serve_old(now).expect("it is good").head.body.expect("a GET gets a body"), *of, *cache, "instead");
                    let a = &model.answers[id];
                    let until = if how == Use::Error { a.error_until } else { a.updating_until };
                    assert!(now < until, "answer {id} given {how:?} at {now}, not until {until}");
                    assert!(!model.changed_since(of.resource, of.ask), "answer {id} given {how:?} after an invalidation");
                }
            }
            // The server says that the old answer is still good, with some fields.
            8 => {
                let (Some(t), Some(flags), Some(m)) = (next(), next(), next()) else { break };
                if tickets.is_empty() {
                    continue;
                }
                let at = usize::from(t) % tickets.len();
                let Ticket { of, ticket, lead, .. } = &mut tickets[at];
                let Some(old) = ticket.serve_old(now) else { continue };
                let id = model.given(&old.head.body.expect("a GET gets a body"), *of, "to be renewed");
                let says = Says::of(flags, m, &cfg.stale);
                let etag = format!("\"{}\"", id + usize::from(flags & 64 != 0));
                let mut fields = says.fields();
                fields.push((b"etag", etag.as_bytes()));
                match ticket.renew(&ResponseView { status: 304, headers: &fields }, now, lead.take()) {
                    Ok(()) => {
                        assert!(says.cacheable && flags & 64 == 0, "answer {id} was renewed by a 304 that forbids it, or is of another version");
                        assert!(!says.varies || model.answers[id].varies, "it depends on more now");
                        assert!(!model.changed_since(of.resource, of.ask), "answer {id} was renewed after an invalidation");
                        let (a, fresh_until) = (&mut model.answers[id], now + says.max_age);
                        a.of.ask = a.of.ask.max(of.ask);
                        a.fresh_until = a.fresh_until.max(fresh_until);
                        a.error_until = a.error_until.max(fresh_until + says.if_error);
                        a.updating_until = a.updating_until.max(fresh_until + says.updating);
                    }
                    Err(back) => *lead = back,
                }
            }
            // Somebody fetches it for all, or waits for who does.
            9 => {
                let Some(t) = next() else { break };
                if tickets.is_empty() {
                    continue;
                }
                let at = usize::from(t) % tickets.len();
                let Ticket { of, ticket, lead, .. } = &mut tickets[at];
                if lead.is_some() || !ticket.may_share(now) {
                    continue;
                }
                let Some((mine, seat)) = ticket.join(None) else { continue };
                *lead = mine;
                waiters.push(Waiter { of: *of, ticket: ticket.clone(), seat, read: Vec::new() });
            }
            // Who waits reads what has come, or leaves.
            10 => {
                let (Some(w), Some(n)) = (next(), next()) else { break };
                if waiters.is_empty() {
                    continue;
                }
                let at = usize::from(w) % waiters.len();
                let Waiter { of, ticket, seat, read } = &mut waiters[at];
                let heard = match seat.poll_head(Waker::noop()) {
                    Poll::Ready(heard) => heard,
                    Poll::Pending if n < 32 => {
                        waiters.swap_remove(at);
                        continue;
                    }
                    Poll::Pending => continue,
                };
                let is_over = match heard {
                    Heard::Comes(coming) => match ticket.follow(&coming, seat, now) {
                        Err(_) => true,
                        Ok(_) => {
                            let mut room = vec![0; usize::from(n) + 1];
                            let got = seat.poll_read(Waker::noop(), &mut room);
                            if let Poll::Ready(Got::Bytes(n)) = got {
                                read.extend_from_slice(&room[..n]);
                            }
                            if read.len() >= 5 {
                                let id = model.given(read, *of, "on its way");
                                let a = &model.answers[id];
                                assert!(a.body.starts_with(read), "answer {id} came with other bytes");
                                assert!(!model.changed_between(of.resource, a.of.ask, of.ask), "answer {id} was asked for before a change that came before its reader");
                                assert!(!matches!(got, Poll::Ready(Got::End)) || a.body == *read, "answer {id} ends too early");
                            }
                            matches!(got, Poll::Ready(Got::End | Got::Cut))
                        }
                    },
                    Heard::Renewed(news) => {
                        if ticket.renew_as(&news) {
                            let old = ticket.serve_old(now).expect("it was renewed").head.body.expect("a GET gets a body");
                            let id = model.given(&old, *of, "renewed by another");
                            let a = &mut model.answers[id];
                            assert!(a.body == *old);
                            a.of.ask = a.of.ask.max(of.ask);
                        }
                        true
                    }
                    Heard::Failed(_) | Heard::Unshared | Heard::Gone => true,
                };
                if is_over {
                    waiters.swap_remove(at);
                }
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
    drop((tickets, writers));
    assert_eq!(flights.under_way(), 0, "nobody fetches anything any more");
    for waiter in waiters {
        assert!(waiter.seat.poll_head(Waker::noop()).is_ready(), "somebody waits for ever");
    }
}
