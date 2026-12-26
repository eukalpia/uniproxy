//! One fetch for many: who waits, what they get, and that nobody waits in vain.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::task::{Poll, Wake, Waker};
use std::time::Duration;

use uniproxy_cache::{Cache, CacheConfig, Flights, Forgotten, Got, Heard, Lead, Lookup, ResponseView, Seat, Stale, StoreTicket, Unfit, Writer};
use uniproxy_io::file::Disk as Wait;

use crate::common::on_disk::{self, Temp, config, fresh, letters, now, until, wait_for};
use crate::common::*;

fn rules() -> CacheConfig {
    CacheConfig { coalesce: true, process_vary: true, max_object_size: 4096, max_age: 3600, ..CacheConfig::new(64 * 1024) }
}

/// The caches of two threads.
fn two(rules: CacheConfig, disk: Option<uniproxy_cache::disk::Disk>) -> [Cache; 2] {
    let (forgotten, flights) = (Arc::new(Forgotten::new()), Arc::new(Flights::default()));
    [(); 2].map(|()| Cache::with(rules, forgotten.clone(), disk.clone(), flights.clone()).unwrap())
}

fn page() -> Req {
    Req::get("a.test", "/a")
}

/// Counts how often it is woken.
#[derive(Default)]
struct Bell(AtomicUsize);

impl Wake for Bell {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, SeqCst);
    }
}

fn bell() -> (Arc<Bell>, Waker) {
    let bell = Arc::new(Bell::default());
    (bell.clone(), bell.into())
}

fn leads(ticket: &StoreTicket) -> (Lead, Seat) {
    match ticket.join(None).unwrap() {
        (Some(lead), seat) => (lead, seat),
        (None, _) => panic!("somebody fetches it already"),
    }
}

fn waits(ticket: &StoreTicket) -> Seat {
    match ticket.join(None).unwrap() {
        (None, seat) => seat,
        (Some(_), _) => panic!("nobody fetches it"),
    }
}

fn accept(ticket: StoreTicket, resp: &Resp, lead: Lead, at: u64) -> Result<Writer, uniproxy_cache::Refused> {
    let fields: Vec<(&[u8], &[u8])> = resp.headers.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
    ticket.accept_for_all(&ResponseView { status: resp.status, headers: &fields }, at, lead)
}

fn heard(seat: &Seat) -> Option<Heard> {
    match seat.poll_head(&bell().1) {
        Poll::Ready(heard) => Some(heard),
        Poll::Pending => None,
    }
}

/// What has come for `seat` so far, and how that ends if it does.
fn read(seat: &mut Seat) -> (Vec<u8>, Option<bool>) {
    let (mut all, mut room) = (Vec::new(), [0; 1000]);
    loop {
        match seat.poll_read(&bell().1, &mut room) {
            Poll::Ready(Got::Bytes(n)) => all.extend_from_slice(&room[..n]),
            Poll::Ready(Got::File(file, at, len)) => {
                let most = room.len().min(usize::try_from(len).unwrap());
                let n = file.read_at(&mut room[..most], at, Wait::Wait).unwrap();
                assert!(n > 0);
                all.extend_from_slice(&room[..n]);
                seat.has_read(n);
            }
            Poll::Ready(Got::End) => return (all, Some(true)),
            Poll::Ready(Got::Cut) => return (all, Some(false)),
            Poll::Pending => return (all, None),
        }
    }
}

#[test]
fn those_who_come_meanwhile_get_what_the_first_one_fetches() {
    let [a, b] = two(rules(), None);
    let first = expect_miss(page().lookup(&a, NOW));
    assert!(first.may_share(NOW));
    let (lead, mut mine) = leads(&first);
    let others: Vec<StoreTicket> = [&a, &b].map(|c| expect_miss(page().lookup(c, NOW))).into();
    let mut seats: Vec<Seat> = others.iter().map(waits).collect();
    let (rings, waker) = bell();
    assert!(seats[1].poll_head(&waker).is_pending());
    let mut writer = accept(first, &fresh().h("content-length", "5"), lead, NOW).unwrap();
    assert_eq!(rings.0.load(SeqCst), 1);
    assert!(writer.body(b"he"));
    let coming = match heard(&seats[1]) {
        Some(Heard::Comes(coming)) => coming,
        other => panic!("{other:?}"),
    };
    let follows = others[1].follow(&coming, &seats[1], NOW).unwrap();
    assert_eq!((follows.head.status, header(&follows.head, "content-length"), follows.part), (200, Some(&b"5"[..]), Some((0, Some(5)))));
    // Everybody reads at a pace of his own, also who comes late.
    assert_eq!(read(&mut seats[1]), (b"he".to_vec(), None));
    let late = expect_miss(page().lookup(&b, NOW));
    let mut last = waits(&late);
    assert!(writer.body(b"llo") && writer.finish(NOW));
    assert_eq!(read(&mut seats[1]), (b"llo".to_vec(), Some(true)));
    for seat in [&mut seats[0], &mut last, &mut mine] {
        assert_eq!(read(seat), (b"hello".to_vec(), Some(true)));
    }
    // The first thread has it now; the other one keeps what it has read.
    assert_eq!(body(&expect_hit(page().lookup(&a, NOW))), b"hello");
    assert!(matches!(page().lookup(&b, NOW), Lookup::Miss(_)));
    late.keep_copy(&coming, &last, NOW);
    assert_eq!(body(&expect_hit(page().lookup(&b, NOW))), b"hello");
    assert_eq!((a.stats().stores, b.stats().stores, b.stats().reserved_bytes), (1, 1, 0));
}

#[test]
fn whoever_waits_hears_of_every_end() {
    let [a, b] = two(rules(), None);
    type End = fn(StoreTicket, Lead);
    let ends: [(&str, End); 5] = [
        ("Gone", |_, lead| drop(lead)),
        ("Failed(502)", |_, lead| lead.failed(502, NOW)),
        ("Unshared", |_, lead| lead.unshared(false, NOW)),
        ("Unshared", |ticket, lead| {
            let refused = accept(ticket, &Resp::ok().h("cache-control", "private"), lead, NOW).unwrap_err();
            assert!(refused.lasts);
            refused.lead.unshared(refused.lasts, NOW);
        }),
        ("Comes", |ticket, lead| drop(accept(ticket, &fresh(), lead, NOW).unwrap())),
    ];
    for (what, end) in ends {
        // (That the last one was not for others has been forgotten by now.)
        let ticket = expect_miss(page().lookup(&a, NOW));
        let (lead, _mine) = leads(&ticket);
        let other = expect_miss(page().lookup(&b, NOW));
        let mut seat = waits(&other);
        let (rings, waker) = bell();
        assert!(seat.poll_head(&waker).is_pending());
        end(ticket, lead);
        assert!(rings.0.load(SeqCst) >= 1, "{what}");
        assert!(format!("{:?}", heard(&seat)).starts_with(&format!("Some({what}")), "{what}: {:?}", heard(&seat));
        if what == "Comes" {
            assert_eq!(read(&mut seat), (Vec::new(), Some(false)), "it was cut");
        }
        // Whoever comes now asks again.
        leads(&other);
    }
}

/// For a while nobody waits for what was not for others, until it is.
#[test]
fn what_is_not_for_others_is_remembered_for_a_moment() {
    let [a, b] = two(rules(), None);
    let ticket = expect_miss(page().lookup(&a, NOW));
    leads(&ticket).0.unshared(true, NOW);
    let shares = |at| expect_miss(page().lookup(&b, at)).may_share(at);
    assert!(!shares(NOW) && !shares(NOW + 59) && shares(NOW + 60));
    assert!(expect_miss(Req::get("a.test", "/b").lookup(&b, NOW)).may_share(NOW));
    // The answer is for all now, whoever has asked for it.
    let (lead, _seat) = leads(&ticket);
    drop(accept(ticket.clone(), &fresh(), lead, NOW).unwrap());
    assert!(shares(NOW));
    leads(&ticket).0.unshared(true, NOW);
    assert!(!shares(NOW));
    drop(fresh().accept(ticket, NOW).unwrap());
    assert!(shares(NOW));
}

#[test]
fn nobody_waits_who_must_not_or_need_not() {
    let shares = |rules: CacheConfig, req: Req| matches!(req.lookup(&two(rules, None)[0], NOW), Lookup::Miss(ticket) if ticket.may_share(NOW));
    assert!(shares(rules(), page()));
    assert!(!shares(CacheConfig { coalesce: false, ..rules() }, page()));
    for own in [page().h("authorization", "Basic eDp5"), page().h("cache-control", "no-cache"), page().h("if-match", "\"1\""), page().method("HEAD")] {
        assert!(!shares(rules(), own.clone()), "{own:?}");
    }
}

/// Who wants another variant than the one that comes finds that out from its head, and waits for his own then.
#[test]
fn an_answer_for_another_coding_is_not_for_all() {
    let [a, b] = two(rules(), None);
    let gzip = |c: &Cache| expect_miss(page().h("accept-encoding", "gzip").lookup(c, NOW));
    let br = |c: &Cache| expect_miss(page().h("accept-encoding", "br").lookup(c, NOW));
    let ticket = gzip(&a);
    let (lead, _mine) = leads(&ticket);
    let (same, other, third) = (gzip(&b), br(&b), br(&a));
    let (same_seat, other_seat) = (waits(&same), waits(&other));
    let _writer = accept(ticket, &fresh().h("vary", "accept-encoding"), lead, NOW).unwrap();
    let Some(Heard::Comes(coming)) = heard(&other_seat) else { panic!() };
    assert!(same.follow(&coming, &same_seat, NOW).is_ok());
    assert_eq!(other.follow(&coming, &other_seat, NOW).unwrap_err(), Unfit::OtherVariant);
    let after = Heard::Comes(coming);
    assert!(other.join(Some(&after)).unwrap().0.is_some());
    let (lead, _seat) = other.join(Some(&after)).unwrap();
    assert!(third.join(Some(&after)).unwrap().0.is_none(), "one fetch for these, too");
    assert!(lead.is_some());
}

/// A change while it is on its way: who has come before may have the old one, and who comes now must not.
#[test]
fn who_comes_after_a_change_does_not_join_what_was_asked_before() {
    let [a, b] = two(rules(), None);
    let ticket = expect_miss(page().lookup(&a, NOW));
    let (lead, mut mine) = leads(&ticket);
    let mut writer = accept(ticket, &fresh(), lead, NOW).unwrap();
    assert!(writer.body(b"old"));
    page().method("PUT").invalidate(&b);
    let after = expect_miss(page().lookup(&b, NOW));
    let (lead, _seat) = leads(&after);
    assert!(!writer.finish(NOW), "nor is it stored");
    assert_eq!(read(&mut mine), (b"old".to_vec(), Some(true)));
    // The end of the old one does not take the new one with it.
    waits(&expect_miss(page().lookup(&a, NOW)));
    let mut writer = accept(after, &fresh(), lead, NOW).unwrap();
    assert!(writer.body(b"new") && writer.finish(NOW));
    assert_eq!(body(&expect_hit(page().lookup(&b, NOW))), b"new");
}

#[test]
fn an_old_answer_is_renewed_for_all_who_have_it() {
    let rules = CacheConfig { coalesce: false, stale: Stale { on: true, if_error: 600, ..Stale::default() }, ..rules() };
    let [a, b] = two(rules, None);
    for c in [&a, &b] {
        assert!(put(c, &page(), &fresh().h("etag", "\"1\""), b"same", NOW));
    }
    let at = NOW + 700;
    let mut first = expect_miss(page().lookup(&a, at));
    let mut second = expect_miss(page().lookup(&b, at));
    assert!(first.may_share(at), "there is an old one");
    let (lead, _mine) = leads(&first);
    let seat = waits(&second);
    let fields: [(&[u8], &[u8]); 1] = [(b"x-new", b"1")];
    first.renew(&ResponseView { status: 304, headers: &fields }, at, Some(lead)).unwrap();
    let Some(Heard::Renewed(news)) = heard(&seat) else { panic!() };
    assert!(second.renew_as(&news));
    assert_eq!(header(&second.serve_old(at).unwrap().head, "x-new"), Some(&b"1"[..]));
    for c in [&a, &b] {
        assert_eq!(header(&expect_hit(page().lookup(c, at)), "x-new"), Some(&b"1"[..]));
    }
    // Who has another version is not told anything by that.
    let c = cache_with(rules);
    assert!(put(&c, &page(), &fresh().h("etag", "\"2\""), b"else", NOW));
    assert!(!expect_miss(page().lookup(&c, at)).renew_as(&news));
}

#[test]
fn a_server_that_has_failed_gets_a_rest_from_those_who_have_an_old_answer() {
    let rules = CacheConfig { stale: Stale { on: true, if_error: 600, ..Stale::default() }, ..rules() };
    let [a, b] = two(rules, None);
    assert!(put(&a, &page(), &fresh(), b"old", NOW));
    let at = NOW + 700;
    let ticket = expect_miss(page().lookup(&a, at));
    assert!(!ticket.has_just_failed(at));
    leads(&ticket).0.failed(504, at);
    assert!(ticket.has_just_failed(at) && ticket.has_just_failed(at + 4) && !ticket.has_just_failed(at + 5));
    assert!(expect_miss(page().lookup(&b, at)).has_just_failed(at));
}

/// Large ones are read from the file while it is written, and little of them is in memory.
#[test]
fn a_large_answer_is_read_from_the_disk_while_it_comes() {
    let dir = Temp::new("flight-large");
    let disk = dir.disk(config(40 * on_disk::MB));
    let [a, b] = two(rules(), Some(disk.clone()));
    let large = letters(10_000_000);
    let ticket = expect_miss(page().lookup(&a, now()));
    let (lead, mut mine) = leads(&ticket);
    let watch = lead.watch();
    let mut writer = accept(ticket, &fresh().h("content-length", large.len().to_string()), lead, now()).unwrap();
    let far = expect_miss(page().h("range", "bytes=9900000-").lookup(&b, now()));
    let seat = waits(&far);
    let Some(Heard::Comes(coming)) = heard(&seat) else { panic!() };
    assert_eq!(far.follow(&coming, &seat, now()).unwrap_err(), Unfit::Far);
    drop(seat);
    let mut got = Vec::new();
    for (n, piece) in large.chunks(50_000).enumerate() {
        assert!(writer.body(piece));
        if n % 7 == 0 {
            got.extend(read(&mut mine).0);
        }
        // (Whoever fetches it waits for a disk that is slower than the server.)
        wait_for("the disk", || watch.poll_room(&bell().1).is_ready());
    }
    let far = expect_miss(page().h("range", "bytes=9900000-").lookup(&b, now()));
    let seat = waits(&far);
    let Some(Heard::Comes(coming)) = heard(&seat) else { panic!() };
    assert!(far.wants_part() && far.follow(&coming, &seat, now()).is_ok(), "all of it is here");
    drop(seat);
    // Who comes now begins at the beginning.
    let late = expect_miss(page().lookup(&b, now()));
    let mut last = waits(&late);
    let Some(Heard::Comes(coming)) = heard(&last) else { panic!() };
    // And a part that is here already can be had.
    let part = expect_miss(page().h("range", "bytes=9000000-9000009").lookup(&b, now()));
    let mut seat = waits(&part);
    let follows = part.follow(&coming, &seat, now()).unwrap();
    assert_eq!((follows.head.status, follows.part), (206, Some((9_000_000, Some(10)))));
    seat.go_to(9_000_000);
    assert!(read(&mut seat).0.starts_with(&large[9_000_000..9_000_010]));
    assert!(writer.finish(now()));
    got.extend(read(&mut mine).0);
    assert!(got == large && read(&mut last) == (large.clone(), Some(true)));
    // Until the file has its name, there is somebody to wait for: nobody asks the server again.
    let miss = |c: &Cache| matches!(page().lookup(c, now()), Lookup::Miss(ticket) if ticket.join(None).unwrap().0.is_some());
    while disk.stats().stored == 0 {
        assert!(!miss(&b) || disk.stats().stored == 1);
    }
    until(&disk, |now| now.files == 1);
    assert!(matches!(page().lookup(&b, now()), Lookup::OnDisk(_)));
}

/// The disk is full, or the answer too large: those who read it get the rest, as fast as the slowest of them,
/// but not slower than that is bearable.
#[test]
fn an_answer_that_is_not_kept_goes_through_a_window() {
    let [a, _] = two(rules(), None);
    let ticket = expect_miss(page().lookup(&a, NOW));
    let (lead, mut quick) = leads(&ticket);
    let mut slow = waits(&expect_miss(page().lookup(&a, NOW)));
    let watch = lead.watch();
    let mut writer = accept(ticket, &fresh(), lead, NOW).unwrap();
    let chunk = letters(3000);
    assert!(writer.body(&chunk) && watch.poll_room(&bell().1).is_ready());
    // More than there is a place for.
    assert!(writer.body(&chunk));
    assert!(expect_miss(page().lookup(&a, NOW)).join(None).unwrap().0.is_some(), "nobody joins any more");
    let (mut sent, mut got) = (6000, read(&mut quick).0.len());
    while watch.poll_room(&bell().1).is_ready() {
        assert!(writer.body(&chunk));
        (sent, got) = (sent + 3000, got + read(&mut quick).0.len());
        assert!(sent < 1_000_000, "the slow one holds it up");
    }
    assert_eq!(sent, got);
    // It goes on when he reads, and without him if he does not.
    let (rings, waker) = bell();
    assert!(watch.poll_room(&waker).is_pending());
    let (room, mut left) = (&mut [0; 10_000], 100_000);
    while left > 0 {
        let Poll::Ready(Got::Bytes(n)) = slow.poll_read(&bell().1, room) else { panic!("{left}") };
        left -= n.min(left);
    }
    assert!(rings.0.load(SeqCst) >= 1 && watch.poll_room(&waker).is_ready());
    while watch.poll_room(&waker).is_ready() {
        assert!(writer.body(&chunk));
        read(&mut quick);
    }
    watch.outrun();
    assert!(watch.poll_room(&waker).is_ready());
    assert_eq!(read(&mut slow).1, Some(false), "cut off, and not told something else");
    assert!(!writer.finish(NOW), "it is not stored");
    assert_eq!(read(&mut quick), (Vec::new(), Some(true)));
    assert_eq!(a.stats().reserved_bytes, 0);
}

#[test]
fn a_disk_that_fails_in_the_middle_costs_nobody_the_answer() {
    let dir = Temp::new("flight-faults");
    let faults = Arc::new(on_disk::Faults::default());
    let disk = dir.disk_of(config(40 * on_disk::MB), Box::new(on_disk::Faulty(dir.dir(), faults.clone())), on_disk::HOST);
    let [a, _] = two(rules(), Some(disk.clone()));
    let large = letters(2_000_000);
    let ticket = expect_miss(page().lookup(&a, now()));
    let (lead, mut seat) = leads(&ticket);
    let watch = lead.watch();
    let mut writer = accept(ticket, &fresh(), lead, now()).unwrap();
    assert!(writer.body(&large[..1_000_000]));
    wait_for("some of it is written", || disk.stats().bytes > 500_000);
    faults.left.store(100_000, SeqCst);
    faults.is_full.store(true, SeqCst);
    let mut got = read(&mut seat).0;
    for piece in large[1_000_000..].chunks(10_000) {
        writer.body(piece);
        wait_for("there is room", || {
            got.extend(read(&mut seat).0);
            watch.poll_room(&bell().1).is_ready()
        });
    }
    writer.finish(now());
    wait_for("it is over", || {
        let (more, end) = read(&mut seat);
        got.extend(more);
        end.is_some()
    });
    assert!(got == large, "{} of {}", got.len(), large.len());
    drop(seat);
    wait_for("nothing is left of it", || dir.files().is_empty() && disk.stats().bytes == 0);
}

#[test]
fn the_fetch_hears_when_nobody_waits_any_more() {
    let [a, b] = two(rules(), None);
    let ticket = expect_miss(page().lookup(&a, NOW));
    let (lead, mine) = leads(&ticket);
    let other = waits(&expect_miss(page().lookup(&b, NOW)));
    let (watch, (rings, waker)) = (lead.watch(), bell());
    assert!(watch.poll_alone(&waker).is_pending());
    drop(mine);
    assert!(watch.poll_alone(&waker).is_pending());
    let before = rings.0.load(SeqCst);
    drop(other);
    assert!(rings.0.load(SeqCst) > before && watch.poll_alone(&waker).is_ready());
    // Somebody comes again.
    let _again = waits(&expect_miss(page().lookup(&b, NOW)));
    assert!(!watch.is_alone());
    // Not too many go on alone.
    let alone: Vec<_> = (0..1000).map_while(|_| watch.go_on()).collect();
    assert!((100..1000).contains(&alone.len()), "{}", alone.len());
    drop(alone);
    assert!(watch.go_on().is_some());
}

/// Threads that wait, and one that fetches and may break off at any point: nobody sleeps for ever.
#[test]
fn no_wake_up_is_lost_between_threads() {
    struct Sleeper(std::thread::Thread);
    impl Wake for Sleeper {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    fn block<T>(mut poll: impl FnMut(&Waker) -> Poll<T>) -> T {
        let waker = Waker::from(Arc::new(Sleeper(std::thread::current())));
        let end = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Poll::Ready(done) = poll(&waker) {
                return done;
            }
            std::thread::park_timeout(Duration::from_secs(20));
            assert!(std::time::Instant::now() < end, "nobody has woken it");
        }
    }
    let (forgotten, flights) = (Arc::new(Forgotten::new()), Arc::new(Flights::default()));
    let (fetched, bytes) = (AtomicUsize::new(0), letters(3000));
    std::thread::scope(|threads| {
        for n in 0..8usize {
            let (forgotten, flights, fetched, bytes) = (forgotten.clone(), flights.clone(), &fetched, &bytes);
            threads.spawn(move || {
                let c = Cache::with(rules(), forgotten, None, flights).unwrap();
                for round in 0..400usize {
                    let ticket = match page().lookup(&c, NOW) {
                        Lookup::Hit(r) => {
                            assert!(body(&r) == bytes);
                            if round % 5 == n % 5 {
                                page().method("DELETE").invalidate(&c);
                            }
                            continue;
                        }
                        Lookup::Miss(ticket) => *ticket,
                        other => panic!("{}", kind(&other)),
                    };
                    let (lead, mut seat) = ticket.join(None).unwrap();
                    if let Some(lead) = lead {
                        fetched.fetch_add(1, SeqCst);
                        match (round + n) % 7 {
                            0 => drop(lead),
                            1 => lead.failed(503, NOW),
                            cut => {
                                let mut writer = match accept(ticket, &fresh(), lead, NOW) {
                                    Ok(writer) => writer,
                                    // There was a change since it has asked.
                                    Err(refused) => {
                                        assert!(!refused.lasts);
                                        refused.lead.unshared(false, NOW);
                                        continue;
                                    }
                                };
                                let pieces = if cut == 2 { 3 } else { 10 };
                                bytes.chunks(300).take(pieces).for_each(|piece| assert!(writer.body(piece)));
                                if pieces == 10 {
                                    writer.finish(NOW);
                                }
                            }
                        }
                        continue;
                    }
                    if let Heard::Comes(coming) = block(|waker| seat.poll_head(waker)) {
                        let (mut all, mut room) = (Vec::new(), [0; 700]);
                        let end = loop {
                            match block(|waker| seat.poll_read(waker, &mut room)) {
                                Got::Bytes(n) => all.extend_from_slice(&room[..n]),
                                end => break end,
                            }
                        };
                        assert!(bytes.starts_with(&all) && (matches!(end, Got::Cut) || all == *bytes));
                        ticket.keep_copy(&coming, &seat, NOW);
                    }
                }
            });
        }
    });
    assert_eq!(flights.under_way(), 0);
    assert!(fetched.load(SeqCst) > 100);
}
