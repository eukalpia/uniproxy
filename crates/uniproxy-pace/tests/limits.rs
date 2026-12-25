//! Limits on a clock that the tests move themselves.

use std::sync::Arc;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use uniproxy_pace::{Limit, Limits, MAX_KEYS, Rate, Turns, Way};

const SECOND: Duration = Duration::from_secs(1);
const MS: Duration = Duration::from_millis(1);
/// What a clock may be behind.
const LAG: Duration = Duration::from_millis(50);

/// Now, but not before the moment that the clocks count from: that is when the first one begins.
fn start() -> Instant {
    drop(begin(&each(1, 1), "", Instant::now()));
    Instant::now()
}

fn rate(bytes: u64) -> Rate {
    Rate::new(bytes, SECOND).unwrap()
}

fn each(bytes: u64, min_size: usize) -> Arc<Limit> {
    Arc::new(Limit::each("each", Way::Down, rate(bytes), min_size))
}

fn together(bytes: u64, min_size: usize) -> Arc<Limit> {
    Arc::new(Limit::together("together", Way::Down, rate(bytes), min_size, "src"))
}

fn begin(limit: &Arc<Limit>, key: &str, now: Instant) -> Turns {
    limit.begin(limit.rate(), key.as_bytes(), now)
}

/// Sends pieces for as long as `time`, waiting for each, and returns how many bytes went.
fn sends_for(turns: &Turns, start: Instant, time: Duration) -> u64 {
    let (mut now, mut sent) = (start, 0);
    loop {
        let n = turns.piece();
        now = now.max(turns.book(n, now));
        if now >= start + time {
            turns.give_back(n);
            return sent;
        }
        sent += n as u64;
    }
}

#[test]
fn a_rate_needs_bytes_and_time() {
    assert_eq!(Rate::new(0, SECOND), None);
    assert_eq!(Rate::new(1, Duration::ZERO), None);
    let r = rate(100);
    assert_eq!(r.or(None, None), r);
    assert_eq!(r.or(Some(0), Some(Duration::ZERO)), r);
    assert_eq!(r.or(Some(5), Some(MS)), Rate::new(5, MS).unwrap());
}

#[test]
fn the_pieces_come_evenly_from_the_first_on() {
    let now = start();
    let turns = begin(&each(100_000, 1), "", now);
    let n = turns.piece();
    assert_eq!(n, 2_000); // 20 ms of it
    let times: Vec<Duration> = (0..5).map(|_| turns.book(n, now) - now).collect();
    assert_eq!(times, [0, 20, 40, 60, 80].map(|ms| ms * MS));
}

#[test]
fn a_piece_is_not_smaller_than_asked_and_not_more_than_a_period_lets_through() {
    let now = start();
    assert_eq!(begin(&each(10_000, 1460), "", now).piece(), 1460);
    assert_eq!(begin(&each(100, 1460), "", now).piece(), 100);
    assert_eq!(begin(&each(1, 0), "", now).piece(), 1);
}

#[test]
fn a_stream_has_the_rate_that_it_was_given() {
    let (now, limit) = (start(), each(1_000_000, 1460));
    let slow = limit.begin(rate(10_000), b"", now);
    let sent = sends_for(&slow, now, 10 * SECOND);
    assert!((99_000..=102_000).contains(&sent), "{sent}");
    let own = sends_for(&begin(&limit, "", now), now, SECOND);
    assert!((980_000..=1_020_000).contains(&own), "{own}");
}

#[test]
fn a_short_delay_is_caught_up_on_and_a_long_one_is_not() {
    let start = start();
    let turns = begin(&each(1_000_000, 1), "", start);
    assert_eq!(turns.book(20_000, start), start);
    // 30 ms late: the next piece takes the time since then.
    let late = start + 50 * MS;
    assert_eq!(turns.book(20_000, late), start + 20 * MS);
    assert_eq!(turns.book(20_000, late), start + 40 * MS);
    // A stream that was silent for long has not saved anything up.
    let much_later = start + 60 * SECOND;
    assert_eq!(turns.book(20_000, much_later), much_later - LAG);
}

#[test]
fn what_is_given_back_goes_to_the_next() {
    let now = start();
    let turns = begin(&each(1_000, 1), "", now);
    assert_eq!(turns.book(1_000, now), now);
    turns.give_back(1_000);
    assert_eq!(turns.book(500, now), now);
    assert_eq!(turns.book(1, now), now + 500 * MS);
    // More than was ever booked: no harm.
    turns.give_back(usize::MAX);
    assert!(turns.book(1, now) <= now);
}

#[test]
fn streams_with_one_key_take_turns_and_others_do_not_wait() {
    let (now, limit) = (start(), together(100_000, 1));
    let [a, b, other] = ["x", "x", "y"].map(|key| begin(&limit, key, now));
    assert_eq!((a.piece(), other.piece()), (1_000, 2_000));
    assert_eq!(a.book(1_000, now), now);
    assert_eq!(b.book(1_000, now), now + 10 * MS);
    assert_eq!(a.book(1_000, now), now + 20 * MS);
    assert_eq!(other.book(1_000, now), now);
    assert_eq!(limit.keys(), 2);
    drop(b);
    assert_eq!(a.piece(), 2_000);
}

#[test]
fn a_shared_rate_is_the_same_for_all() {
    let (now, limit) = (start(), together(1_000, 1));
    let turns = limit.begin(rate(1_000_000), b"x", now);
    assert_eq!(turns.book(1_000, now), now);
    assert_eq!(turns.book(1, now), now + SECOND);
}

#[test]
fn many_short_streams_are_not_faster_than_one() {
    let (now, limit) = (start(), together(1_000, 1));
    let begins: Vec<Duration> = (0..4).map(|_| begin(&limit, "x", now).book(5_000, now) - now).collect();
    assert_eq!(begins, [0, 5, 10, 15].map(|s| s * SECOND));
}

/// Keys that a client chooses cannot make the table grow without end: those booked far ahead
/// give their place to the next key, and streams that are open keep their own clock.
#[test]
fn the_keys_kept_have_a_bound() {
    let (now, limit) = (start(), together(1_000, 1));
    for i in 0..MAX_KEYS + 10_000 {
        begin(&limit, &format!("ahead {i}"), now).book(1_000_000, now);
    }
    assert!(limit.keys() <= MAX_KEYS, "{}", limit.keys());

    let held: Vec<Turns> = (0..MAX_KEYS + 100).map(|i| begin(&limit, &format!("held {i}"), now)).collect();
    assert!(limit.keys() <= MAX_KEYS, "{}", limit.keys());
    let last = held.last().expect("a stream");
    assert!(last.piece() > 0);
}

#[test]
fn a_key_is_forgotten_when_its_clock_says_nothing_more() {
    let (now, limit) = (start(), together(1_000, 1));
    drop(begin(&limit, "x", now));
    assert_eq!(limit.keys(), 0);
    // Booked far ahead: they stay, until a sweep finds that their time is over.
    for i in 0..5_000 {
        begin(&limit, &i.to_string(), now).book(1_000_000, now);
    }
    assert_eq!(limit.keys(), 5_000);
    let later = now + 2_000 * SECOND;
    let streams: Vec<Turns> = (0..10_000).map(|i| begin(&limit, &format!("new {i}"), later)).collect();
    assert_eq!(limit.keys(), 10_000);
    drop(streams);
}

#[test]
fn threads_share_a_clock_without_losing_a_byte() {
    let (now, limit) = (start(), together(1_000_000, 1));
    let keep = begin(&limit, "x", now);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..1_000 {
                    begin(&limit, "x", now).book(100, now);
                }
            });
        }
    });
    assert_eq!(keep.book(1, now), now + 800 * MS);
    assert_eq!(limit.keys(), 1);
}

#[test]
fn limits_are_found_by_name() {
    let limits: Limits = [Limit::each("a", Way::Up, rate(1), 1), Limit::together("b", Way::Down, rate(2), 1, "src")].into_iter().collect();
    let a = limits.get("a").unwrap();
    assert_eq!((a.name(), a.way(), a.rate(), a.per()), ("a", Way::Up, rate(1), None));
    assert_eq!(limits.get("b").unwrap().per(), Some("src"));
    assert!(limits.get("c").is_none());
    assert_eq!(limits.iter().count(), 2);
}

proptest! {
    /// Whatever the sizes and the delays, no more goes than the rate allows, but for one piece
    /// and what a short delay lets catch up on.
    #[test]
    fn never_more_than_the_rate(bytes in 1u64..10_000_000, steps in prop::collection::vec((1usize..70_000, 0u64..200), 1..60)) {
        let start = start();
        let turns = begin(&each(bytes, 1), "", start);
        let (mut now, mut before) = (start, 0u64);
        for (n, late) in steps {
            now = now.max(turns.book(n, now));
            // `before` bytes have gone, and it is now `now`.
            let allowed = bytes as f64 * (now - start + LAG).as_secs_f64() + 1.0;
            prop_assert!(before as f64 <= allowed * 1.000_001, "{before} > {allowed}");
            before += n as u64;
            now += Duration::from_millis(late);
        }
    }
}
