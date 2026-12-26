//! Answers that are not fresh any more: who gets them, for how long, and how the server says that they are still
//! good.

use uniproxy_cache::{CacheConfig, Lookup, ResponseView, Stale, StoreTicket, Use, Valid};

use crate::common::*;

const DAY: u64 = 24 * 3600;

fn config() -> CacheConfig {
    let stale = Stale { on: true, if_error: 600, while_revalidate: 60, most: DAY };
    CacheConfig { stale, max_age: DAY, process_vary: true, max_object_size: 10_000, ..CacheConfig::new(100_000) }
}

fn page() -> Req {
    Req::get("a.test", "/a")
}

fn for_10s(more: &str) -> Resp {
    Resp::ok().h("cache-control", format!("max-age=10{more}"))
}

/// Up to how many seconds after its freshness an answer is given at once, and up to how many instead of an error.
fn windows(cfg: CacheConfig, resp: &Resp) -> (u64, u64) {
    let until = |how| {
        let c = cache_with(cfg);
        assert!(put(&c, &page(), resp, b"old", NOW), "{resp:?}");
        let is = |after: u64| match page().lookup(&c, NOW + 10 + after) {
            Lookup::Miss(ticket) => ticket.old_is_good(how, NOW + 10 + after),
            other => panic!("{}", kind(&other)),
        };
        // (What is found once too old is gone: from the shortest on.)
        (0..).map(|n: u64| if n < 10 { n } else { n * n }).take_while(|n| is(*n)).last().map_or(0, |n| n + 1)
    };
    (until(Use::Updating), until(Use::Error))
}

#[test]
fn without_the_key_nothing_is_left_after_the_freshness() {
    let c = cache_with(CacheConfig { stale: Stale::default(), ..config() });
    assert!(put(&c, &page(), &for_10s(", stale-if-error=600, stale-while-revalidate=600").h("etag", "\"1\""), b"x", NOW));
    let ticket = expect_miss(page().lookup(&c, NOW + 10));
    assert!(!ticket.has_old());
    assert_eq!(c.stats().entries, 0);
}

#[test]
fn the_windows_are_those_of_the_operator_or_of_the_server() {
    // (The function tells the last step within a window: the steps are n * n.)
    let within = |window: u64| (0..).map(|n: u64| if n < 10 { n } else { n * n }).take_while(|n| *n < window).last().map_or(0, |n| n + 1);
    for (more, updating, error) in [
        ("", 60, 600),
        (", stale-if-error=5", 60, 5),
        (", stale-while-revalidate=200", 200, 600),
        (", stale-if-error=0, stale-while-revalidate=0", 0, 0),
        // The shorter of two, and what is no number is none.
        (", stale-if-error=300, stale-if-error=\"200\"", 60, 200),
        (", stale-if-error=soon", 60, 0),
        // Never without having asked the server.
        (", must-revalidate", 0, 0),
        (", proxy-revalidate, stale-if-error=600", 0, 0),
        // For us as strict as `proxy-revalidate`, unless the server says more.
        (", s-maxage=10", 0, 0),
        (", s-maxage=10, stale-while-revalidate=200", 200, 0),
    ] {
        assert_eq!(windows(config(), &for_10s(more)), (within(updating), within(error)), "{more}");
    }
    let capped = CacheConfig { stale: Stale { most: 100, ..config().stale }, ..config() };
    assert_eq!(windows(capped, &for_10s(", stale-if-error=100000, stale-while-revalidate=100000")), (within(100), within(100)));
}

#[test]
fn an_old_answer_tells_its_age_and_answers_conditions() {
    let c = cache_with(config());
    assert!(put(&c, &page(), &for_10s("").h("etag", "\"1\"").h("age", "3"), b"old", NOW));
    let at = NOW + 50;
    let old = |req: Req| expect_miss(req.lookup(&c, at)).serve_old(at).unwrap().head;
    let whole = old(page());
    assert_eq!((whole.status, body(&whole), age_of(&whole)), (200, &b"old"[..], 53));
    let same = old(page().h("if-none-match", "\"1\""));
    assert_eq!((same.status, same.body.is_none(), age_of(&same)), (304, true, 53));
    let head = old(page().method("HEAD"));
    assert_eq!((head.status, head.body.is_none(), header(&head, "content-length")), (200, true, Some(&b"3"[..])));
}

/// What is asked for in another way, or not to be answered from a cache, does not get an old answer either.
#[test]
fn an_old_answer_is_for_the_same_requests_as_a_fresh_one() {
    let c = cache_with(config());
    assert!(put(&c, &page().h("accept-encoding", "gzip"), &for_10s("").h("vary", "accept-encoding"), b"old", NOW));
    let has_old = |req: Req| matches!(req.lookup(&c, NOW + 20), Lookup::Miss(ticket) if ticket.has_old());
    assert!(has_old(page().h("accept-encoding", "gzip")));
    for other in [
        page(),
        page().h("accept-encoding", "br"),
        page().h("accept-encoding", "gzip").h("authorization", "Basic eDp5"),
        page().h("accept-encoding", "gzip").h("cache-control", "no-cache"),
        page().h("accept-encoding", "gzip").h("cache-control", "no-store"),
        page().h("accept-encoding", "gzip").h("if-match", "\"1\""),
        page().h("accept-encoding", "gzip").method("POST"),
        Req::get("a.test", "/a").h("accept-encoding", "gzip").scope("other"),
    ] {
        assert!(!has_old(other.clone()), "{other:?}");
    }
}

#[test]
fn a_change_ends_an_old_answer_at_once() {
    let c = cache_with(config());
    assert!(put(&c, &page(), &for_10s("").h("etag", "\"1\""), b"old", NOW));
    let at = NOW + 20;
    // One request has found it, and waits for the server.
    let mut waits = expect_miss(page().lookup(&c, at));
    assert!(waits.old_is_good(Use::Error, at) && waits.old_is_good(Use::Updating, at));
    page().method("DELETE").invalidate(&c);
    assert!(!waits.old_is_good(Use::Error, at) && !waits.old_is_good(Use::Updating, at));
    // Nor does it come back when the server says that it was good.
    assert!(renew(&mut waits, &[("etag", "\"1\"")], at).is_err());
    assert!(!expect_miss(page().lookup(&c, at)).has_old());
}

fn renew(ticket: &mut StoreTicket, fields: &[(&str, &str)], now: u64) -> Result<(), ()> {
    let fields: Vec<(&[u8], &[u8])> = fields.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
    ticket.renew(&ResponseView { status: 304, headers: &fields }, now, None).map_err(drop)
}

/// An answer with these fields that is past, and what is asked about it.
fn past(more: &[(&'static str, &str)]) -> (uniproxy_cache::Cache, StoreTicket) {
    let c = cache_with(CacheConfig { keep: 1000, stale: Stale::default(), ..config() });
    let resp = more.iter().fold(Resp::ok(), |resp, (n, v)| resp.h(n, *v));
    assert!(put(&c, &page(), &resp, b"old", NOW));
    let ticket = expect_miss(page().lookup(&c, NOW + 500));
    (c, ticket)
}

#[test]
fn what_can_be_renewed_is_kept_for_that_and_given_to_nobody() {
    let (_, ticket) = past(&[("cache-control", "max-age=10"), ("etag", "\"1\""), ("last-modified", "Tue, 14 Nov 2023 00:00:00 GMT")]);
    assert_eq!(ticket.conditions(), [("if-none-match", &b"\"1\""[..]), ("if-modified-since", b"Tue, 14 Nov 2023 00:00:00 GMT")]);
    assert!(!ticket.old_is_good(Use::Error, NOW + 500) && !ticket.old_is_good(Use::Updating, NOW + 500));
    // Without anything to ask about, it is of no use.
    let (c, ticket) = past(&[("cache-control", "max-age=10")]);
    assert!(!ticket.has_old() && c.stats().entries == 0);
}

#[test]
fn a_304_makes_it_fresh_again_with_the_new_fields() {
    let (c, mut ticket) = past(&[("cache-control", "max-age=10"), ("etag", "\"1\""), ("x-a", "old"), ("x-b", "stays"), ("content-type", "image/png"), ("date", "Tue, 14 Nov 2023 22:13:20 GMT")]);
    let at = NOW + 500;
    let fields = [("cache-control", "max-age=20"), ("x-a", "new"), ("x-c", "more"), ("content-length", "77"), ("content-type", "text/html"), ("content-encoding", "br"), ("etag", "W/\"1\""), ("connection", "x")];
    renew(&mut ticket, &fields, at).unwrap();
    let now = ticket.serve_old(at).unwrap().head;
    let hit = expect_hit(page().lookup(&c, at + 19));
    for r in [&now, &hit] {
        assert_eq!(body(r), b"old");
        for (name, value) in [("cache-control", "max-age=20"), ("x-a", "new"), ("x-b", "stays"), ("x-c", "more"), ("content-length", "3"), ("content-type", "image/png"), ("etag", "\"1\"")] {
            assert_eq!((header(r, name), header_count(r, name)), (Some(value.as_bytes()), 1), "{name}");
        }
        assert_eq!((header(r, "content-encoding"), header(r, "connection")), (None, None));
        assert_eq!(header(r, "date"), Some(date(at).as_bytes()), "that of the 304, which has none");
    }
    assert_eq!((age_of(&now), age_of(&hit)), (0, 19));
    assert!(expect_miss(page().lookup(&c, at + 20)).has_old());
    assert_eq!((c.stats().entries, c.stats().stores), (1, 1), "the body was not stored again");
}

#[test]
fn what_a_304_forbids_or_does_not_mean_is_not_renewed() {
    let stored = [("cache-control", "max-age=10"), ("etag", "\"1\"")];
    for (fields, why) in [
        (&[("set-cookie", "a=b")][..], "it is for one client"),
        (&[("cache-control", "private")], "private"),
        (&[("cache-control", "no-store")], "no-store"),
        (&[("cache-control", "no-cache")], "no-cache"),
        (&[("etag", "\"2\"")], "another version"),
        (&[("vary", "origin")], "it depends on more than was known"),
        (&[("vary", "*")], "on anything"),
        (&[("cache-control", "max-age=0")], "it is not fresh"),
        (&[("connection", "cache-control"), ("cache-control", "max-age=9")], "nobody knows what it says"),
    ] {
        let (c, mut ticket) = past(&stored);
        assert!(renew(&mut ticket, fields, NOW + 500).is_err(), "{why}");
        assert!(expect_miss(page().lookup(&c, NOW + 500)).has_old(), "{why}: it is as old as before");
        ticket.forget_old();
        assert_eq!(c.stats().entries, 0);
    }
}

/// The cache may keep something else than the server has sent, under a name of its own.
#[test]
fn the_server_is_asked_with_its_own_words() {
    let c = cache_with(config());
    let mut ticket = expect_miss(page().lookup(&c, NOW));
    ticket.comes_as([(&b"ETag"[..], &b"\"of the server\""[..])].into_iter());
    assert!(store(ticket, &for_10s("").h("etag", "W/\"zipped\""), b"old", NOW));
    let ticket = expect_miss(page().lookup(&c, NOW + 20));
    assert_eq!(ticket.conditions(), [("if-none-match", &b"\"of the server\""[..])]);
    assert_eq!(header(&ticket.serve_old(NOW + 20).unwrap().head, "etag"), Some(&b"W/\"zipped\""[..]));
}

/// A long body may take longer than its answer is fresh.
#[test]
fn what_is_past_when_it_has_come_is_kept_if_it_is_of_use() {
    let keeps = CacheConfig { keep: 1000, stale: Stale::default(), ..config() };
    for (cfg, after, is_kept) in [(keeps, 10, true), (keeps, 1010, false), (config(), 100, true), (CacheConfig { stale: Stale::default(), ..config() }, 10, false)] {
        let c = cache_with(cfg);
        assert_eq!(put_split(&c, &page(), &for_10s("").h("etag", "\"1\""), b"slow", NOW, NOW + after), is_kept, "{after}");
        assert_eq!(expect_miss(page().lookup(&c, NOW + after)).has_old(), is_kept, "{after}");
    }
}

#[test]
fn a_new_answer_takes_the_place_of_the_old_one() {
    let c = cache_with(config());
    assert!(put(&c, &page(), &for_10s(""), b"old", NOW));
    assert!(put(&c, &page(), &for_10s(""), b"new", NOW + 20));
    assert_eq!(c.stats().entries, 1);
    assert_eq!(body(&expect_hit(page().lookup(&c, NOW + 21))), b"new");
}

// ---- By status --------------------------------------------------------------------------------------------

fn valid(times: &[(u16, u64)]) -> CacheConfig {
    let mut valid = Valid::default();
    assert!(times.iter().all(|(status, time)| valid.set(*status, *time)));
    CacheConfig { valid, ..config() }
}

#[test]
fn a_time_by_status_is_for_answers_that_say_none() {
    let fresh_for = |cfg: CacheConfig, resp: Resp| {
        let c = cache_with(cfg);
        if !put(&c, &page(), &resp, b"x", NOW) {
            return None;
        }
        let hit = expect_hit(page().lookup(&c, NOW));
        assert_eq!((hit.status, body(&hit)), (resp.status, &b"x"[..]));
        (1..5000).take_while(|n| matches!(page().lookup(&c, NOW + n), Lookup::Hit(_))).last()
    };
    let times = || valid(&[(200, 100), (301, 200), (404, 50), (410, 0)]);
    assert_eq!(fresh_for(times(), Resp::ok()), Some(99));
    assert_eq!(fresh_for(times(), Resp::ok().h("etag", "\"1\"")), Some(99), "not max_age, which it was without");
    assert_eq!(fresh_for(times(), Resp::ok().h("cache-control", "max-age=7")), Some(6), "the server knows better");
    assert_eq!(fresh_for(times(), Resp::status(301).h("location", "/b")), Some(199));
    assert_eq!(fresh_for(times(), Resp::status(404)), Some(49));
    assert_eq!(fresh_for(times(), Resp::status(410)), None, "only if it says so itself");
    assert_eq!(fresh_for(times(), Resp::status(410).h("cache-control", "max-age=7")), Some(6));
    for never in [
        Resp::status(302),
        Resp::status(500).h("cache-control", "max-age=7"),
        Resp::status(404).h("cache-control", "no-cache"),
        Resp::status(404).h("cache-control", "private"),
        Resp::status(404).h("cache-control", "max-age=0"),
        Resp::ok().h("set-cookie", "a=b"),
        Resp::ok().h("expires", "0"),
        Resp::ok().h("vary", "cookie"),
        Resp::status(206).h("content-range", "bytes 0-0/9"),
    ] {
        assert_eq!(fresh_for(times(), never.clone()), None, "{never:?}");
    }
    // As it was before there was such a key.
    assert_eq!(fresh_for(config(), Resp::status(404).h("cache-control", "max-age=7")), None);
    let mut none = Valid::default();
    for status in [100, 101, 206, 304, 401, 407, 412, 416, 421, 425, 429, 600] {
        assert!(!none.set(status, 10), "{status}");
    }
}

/// Conditions and parts are for an answer that is good.
#[test]
fn a_stored_404_is_a_404_whatever_the_client_has() {
    let c = cache_with(valid(&[(404, 50)]));
    assert!(put(&c, &page(), &Resp::status(404).h("etag", "\"1\""), b"no such page", NOW));
    let r = expect_hit(page().h("if-none-match", "\"1\"").lookup(&c, NOW));
    assert_eq!((r.status, body(&r)), (404, &b"no such page"[..]));
}

/// An old error stands in for nothing, and an old 404 is not given for longer than it has to be.
#[test]
fn old_errors_are_of_little_use() {
    let window = |status, how| {
        let c = cache_with(valid(&[(404, 10), (503, 10)]));
        assert!(put(&c, &page(), &Resp::status(status), b"x", NOW));
        expect_miss(page().lookup(&c, NOW + 11)).old_is_good(how, NOW + 11)
    };
    assert_eq!((window(404, Use::Updating), window(404, Use::Error)), (false, true));
    assert_eq!((window(503, Use::Updating), window(503, Use::Error)), (false, false));
}
