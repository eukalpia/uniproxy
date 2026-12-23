//! Random sequences of cache operations. After every step:
//!  - accounted bytes never exceed `total_max_size`, and reserved bytes never exceed bytes;
//!  - a hit's body belongs to the requested key, never to another one;
//!  - once every writer is gone, nothing stays reserved.

use crate::common;

use common::*;
use proptest::prelude::*;
use uniproxy_cache::{CacheConfig, Lookup, Writer};

const TOTAL: usize = 6000;
const MAX_OBJECT: usize = 3000;
const HOSTS: [&str; 3] = ["a.test", "b.test", "c.test"];
const PATHS: [&str; 4] = ["/p0", "/p1", "/p2", "/p3?q=1"];
const ENCODINGS: [&str; 3] = ["gzip", "br", "gzip, br"];
const MAX_OPEN_WRITERS: usize = 4;

#[derive(Debug, Clone)]
enum Op {
    Get {
        host: usize,
        path: usize,
        ae: usize,
    },
    Store {
        host: usize,
        path: usize,
        ae: usize,
        max_age: u16,
        filler: u16,
    },
    Start {
        host: usize,
        path: usize,
        ae: usize,
    },
    Feed {
        slot: usize,
        len: u16,
    },
    Finish {
        slot: usize,
    },
    Drop {
        slot: usize,
    },
    Invalidate {
        host: usize,
        path: usize,
    },
    Advance {
        secs: u16,
    },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0..3usize, 0..4usize, 0..3usize).prop_map(|(host, path, ae)| Op::Get { host, path, ae }),
        (0..3usize, 0..4usize, 0..3usize, 0..120u16, 0..400u16).prop_map(
            |(host, path, ae, max_age, filler)| Op::Store {
                host,
                path,
                ae,
                max_age,
                filler
            }
        ),
        (0..3usize, 0..4usize, 0..3usize).prop_map(|(host, path, ae)| Op::Start { host, path, ae }),
        (0..MAX_OPEN_WRITERS, 0..600u16).prop_map(|(slot, len)| Op::Feed { slot, len }),
        (0..MAX_OPEN_WRITERS).prop_map(|slot| Op::Finish { slot }),
        (0..MAX_OPEN_WRITERS).prop_map(|slot| Op::Drop { slot }),
        (0..3usize, 0..4usize).prop_map(|(host, path)| Op::Invalidate { host, path }),
        (0..200u16).prop_map(|secs| Op::Advance { secs }),
    ]
}

/// The body of a key starts with a prefix that names the key exactly. A hit whose body
/// starts with another key's prefix has been mixed up.
fn prefix(host: &str, path: &str) -> String {
    format!("H[{host}]P[{path}]|")
}

fn request(host: usize, path: usize, ae: usize) -> Req {
    Req::get(HOSTS[host], PATHS[path]).h("accept-encoding", ENCODINGS[ae])
}

fn config() -> CacheConfig {
    CacheConfig {
        process_vary: true,
        max_object_size: MAX_OBJECT,
        ..CacheConfig::new(TOTAL)
    }
}

fn body_for(host: usize, path: usize, filler: u16) -> Vec<u8> {
    let mut b = prefix(HOSTS[host], PATHS[path]).into_bytes();
    b.extend(std::iter::repeat_n(b'x', filler as usize));
    b
}

fn vary_response(max_age: u16) -> Resp {
    Resp::ok()
        .h("cache-control", format!("max-age={max_age}"))
        .h("vary", "Accept-Encoding")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn random_operations_respect_budget_and_key_isolation(ops in prop::collection::vec(op(), 1..200)) {
        let c = cache_with(config());
        let mut now = NOW;
        let mut writers: Vec<Option<Writer>> = (0..MAX_OPEN_WRITERS).map(|_| None).collect();

        for op in ops {
            match op {
                Op::Get { host, path, ae } => {
                    if let Lookup::Hit(r) = request(host, path, ae).lookup(&c, now) {
                        prop_assert!(
                            body(&r).starts_with(prefix(HOSTS[host], PATHS[path]).as_bytes()),
                            "hit served a body for another key"
                        );
                    }
                }
                Op::Store { host, path, ae, max_age, filler } => {
                    if let Lookup::Miss(ticket) = request(host, path, ae).lookup(&c, now)
                        && let Some(mut w) = vary_response(max_age).accept(ticket, now)
                        && w.body(&body_for(host, path, filler))
                    {
                        w.finish(now);
                    }
                }
                Op::Start { host, path, ae } => {
                    if let Some(slot) = writers.iter().position(Option::is_none)
                        && let Lookup::Miss(ticket) = request(host, path, ae).lookup(&c, now)
                        && let Some(mut w) = vary_response(90).accept(ticket, now)
                        && w.body(prefix(HOSTS[host], PATHS[path]).as_bytes())
                    {
                        writers[slot] = Some(w);
                    }
                }
                Op::Feed { slot, len } => {
                    if let Some(Some(w)) = writers.get_mut(slot)
                        && !w.body(&vec![b'x'; len as usize])
                    {
                        writers[slot] = None;
                    }
                }
                Op::Finish { slot } => {
                    if let Some(w) = writers.get_mut(slot).and_then(Option::take) {
                        w.finish(now);
                    }
                }
                Op::Drop { slot } => {
                    if let Some(entry) = writers.get_mut(slot) {
                        *entry = None;
                    }
                }
                Op::Invalidate { host, path } => {
                    Req::get(HOSTS[host], PATHS[path]).invalidate(&c);
                }
                Op::Advance { secs } => {
                    now += u64::from(secs);
                }
            }

            let s = c.stats();
            prop_assert!(s.bytes <= TOTAL, "accounted {} exceeds budget {}", s.bytes, TOTAL);
            prop_assert!(s.reserved_bytes <= s.bytes);
        }

        writers.clear();
        let s = c.stats();
        prop_assert_eq!(s.reserved_bytes, 0, "a dropped writer left bytes reserved");
        prop_assert!(s.bytes <= TOTAL);
    }
}
