//! Every way from one phase to another, with the times that RFC 9568 gives them.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use uniproxy_vrrp::machine::{Machine, Phase, Settings, Step, Why};
use uniproxy_vrrp::packet::{Envelope, Every, Sum, TTL, build, parse};

const OWN: [u8; 4] = [10, 0, 0, 5];
const LOWER: [u8; 4] = [10, 0, 0, 4];
const HIGHER: [u8; 4] = [10, 0, 0, 6];

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn settings(priority: u8) -> Settings {
    Settings { priority, every: Every::new(ms(1000)).unwrap(), preempt: true, preempt_delay: Duration::ZERO }
}

/// `machine` hears a master.
fn hear(machine: &mut Machine, now: Instant, from: [u8; 4], priority: u8, every: Duration) -> Vec<Step> {
    let e = Envelope { from: from.into(), to: [224, 0, 0, 18].into(), ttl: TTL };
    let bytes = build(51, priority, Every::new(every).unwrap(), [IpAddr::from([10, 0, 0, 100])].into_iter(), e.from, e.to, Sum::WithHeader);
    machine.hear(now, OWN.into(), e.from, &parse(&bytes, &e).unwrap())
}

/// A backup, begun at the returned time.
fn backup(settings: Settings) -> (Machine, Instant) {
    let mut machine = Machine::new(settings);
    let now = Instant::now();
    assert_eq!(machine.start(now), [Step::Now(Phase::Backup, Why::Started)]);
    (machine, now)
}

/// A master, begun at the returned time.
fn master(settings: Settings) -> (Machine, Instant) {
    let (mut machine, _) = backup(settings);
    let now = machine.next().unwrap();
    machine.tick(now);
    assert_eq!(machine.phase(), Phase::Master);
    (machine, now)
}

/// When a backup that has just heard something would take over.
fn wait(machine: &Machine, now: Instant) -> Duration {
    machine.next().unwrap() - now
}

#[test]
fn a_backup_takes_over_after_three_intervals_and_the_skew() {
    let (mut machine, now) = backup(settings(100));
    // 3 s and 156/256 of a second.
    let down = Duration::from_micros(3_609_375);
    assert_eq!(wait(&machine, now), down);
    assert!(machine.tick(now + down - ms(1)).is_empty());
    let steps = machine.tick(now + down);
    assert_eq!(steps, [Step::Take, Step::Advertise(100), Step::Announce, Step::Now(Phase::Master, Why::Silence(down))]);
    assert_eq!(machine.next(), Some(now + down + ms(1000)));
}

#[test]
fn the_higher_priority_is_faster() {
    let waits: Vec<Duration> = [1, 100, 200, 254].map(|p| { let (m, now) = backup(settings(p)); wait(&m, now) }).to_vec();
    assert!(waits.is_sorted_by(|a, b| a > b), "{waits:?}");
    assert!(waits.iter().all(|w| (ms(3000)..ms(4000)).contains(w)), "{waits:?}");
}

#[test]
fn the_owner_is_the_master_at_once_and_yields_to_nobody() {
    let mut machine = Machine::new(settings(255));
    let now = Instant::now();
    assert_eq!(machine.start(now), [Step::Take, Step::Advertise(255), Step::Announce, Step::Now(Phase::Master, Why::Owner)]);
    assert!(hear(&mut machine, now, HIGHER, 255, ms(1000)).is_empty());
    assert!(hear(&mut machine, now, HIGHER, 254, ms(1000)).is_empty());
    assert_eq!(machine.phase(), Phase::Master);
}

#[test]
fn a_backup_stays_one_while_it_hears_a_master() {
    for priority in [100, 101, 254, 255] {
        let (mut machine, mut now) = backup(settings(100));
        for _ in 0..100 {
            now += ms(1000);
            assert!(machine.tick(now).is_empty());
            assert!(hear(&mut machine, now, LOWER, priority, ms(1000)).is_empty());
        }
        assert_eq!(machine.phase(), Phase::Backup);
        assert_eq!(wait(&machine, now), Duration::from_micros(3_609_375));
    }
}

#[test]
fn a_backup_waits_as_long_as_the_master_says() {
    let (mut machine, now) = backup(settings(100));
    hear(&mut machine, now, HIGHER, 200, ms(10_000));
    assert_eq!(wait(&machine, now), Duration::from_micros(36_093_750));
    hear(&mut machine, now, HIGHER, 200, ms(100));
    assert_eq!(wait(&machine, now), Duration::from_nanos(360_937_500));
}

#[test]
fn a_master_that_leaves_is_replaced_within_the_skew() {
    let (mut machine, now) = backup(settings(100));
    hear(&mut machine, now, HIGHER, 200, ms(1000));
    let now = now + ms(500);
    assert!(hear(&mut machine, now, HIGHER, 0, ms(1000)).is_empty());
    let skew = Duration::from_nanos(609_375_000);
    assert_eq!(wait(&machine, now), skew);
    // It cannot be put off by saying so again and again.
    for n in 1..60 {
        hear(&mut machine, now + ms(10 * n), HIGHER, 0, ms(1000));
    }
    assert_eq!(wait(&machine, now), skew);
    let steps = machine.tick(now + skew);
    assert_eq!(steps.last(), Some(&Step::Now(Phase::Master, Why::MasterLeft)));
}

#[test]
fn a_master_with_a_lower_priority_is_replaced() {
    let (mut machine, start) = backup(settings(100));
    for s in 1..=3 {
        assert!(hear(&mut machine, start + ms(1000 * s), HIGHER, 99, ms(1000)).is_empty());
    }
    assert_eq!(wait(&machine, start), Duration::from_micros(3_609_375), "it is not listened to");
    let steps = machine.tick(start + ms(3610));
    assert_eq!(steps.last(), Some(&Step::Now(Phase::Master, Why::Preempted(HIGHER.into(), 99))));
}

#[test]
fn without_preempt_every_master_is_good_enough() {
    let (mut machine, mut now) = backup(Settings { preempt: false, ..settings(100) });
    for _ in 0..100 {
        now += ms(1000);
        assert!(machine.tick(now).is_empty());
        assert!(hear(&mut machine, now, HIGHER, 1, ms(1000)).is_empty());
    }
    assert_eq!(machine.phase(), Phase::Backup);
    // But not one that is silent.
    assert_eq!(machine.tick(now + ms(3610)).len(), 4);
}

#[test]
fn a_lower_master_is_left_alone_for_the_delay() {
    let (mut machine, start) = backup(Settings { preempt_delay: ms(60_000), ..settings(100) });
    let mut now = start;
    let taken = loop {
        now += ms(1000);
        if machine.tick(now).contains(&Step::Take) {
            break now;
        }
        hear(&mut machine, now, HIGHER, 50, ms(1000));
    };
    let after = taken - start;
    assert!(after >= ms(60_000) && after <= ms(66_000), "{after:?}");
    // If the lower one dies in the meantime, nobody waits for the rest of the delay.
    let (mut machine, start) = backup(Settings { preempt_delay: ms(60_000), ..settings(100) });
    hear(&mut machine, start, HIGHER, 50, ms(1000));
    assert_eq!(wait(&machine, start), Duration::from_micros(3_609_375));
}

#[test]
fn a_master_speaks_in_every_interval() {
    let (mut machine, mut now) = master(settings(100));
    for _ in 0..10 {
        now += ms(1000);
        assert!(machine.tick(now - ms(1)).is_empty());
        assert_eq!(machine.tick(now), [Step::Advertise(100)]);
    }
    // After a long pause it speaks once, and not once for every time that it has missed.
    now += ms(60_000);
    assert_eq!(machine.tick(now), [Step::Advertise(100)]);
    assert!(machine.tick(now).is_empty());
}

#[test]
fn of_two_masters_the_one_with_the_higher_priority_stays() {
    let (mut machine, now) = master(settings(100));
    assert_eq!(hear(&mut machine, now, LOWER, 101, ms(1000)), [Step::Release, Step::Advertise(100), Step::Now(Phase::Backup, Why::Yielded(LOWER.into(), 101))]);
    assert_eq!(wait(&machine, now), Duration::from_micros(3_609_375));
    let (mut machine, now) = master(settings(100));
    assert_eq!(hear(&mut machine, now, HIGHER, 99, ms(1000)), [Step::Advertise(100), Step::Announce]);
    assert_eq!(machine.phase(), Phase::Master);
}

#[test]
fn of_two_masters_with_the_same_priority_the_higher_address_stays() {
    let (mut machine, now) = master(settings(100));
    assert_eq!(hear(&mut machine, now, HIGHER, 100, ms(1000))[0], Step::Release);
    let (mut machine, now) = master(settings(100));
    assert_eq!(hear(&mut machine, now, LOWER, 100, ms(1000)), [Step::Advertise(100), Step::Announce]);
    // As numbers, not as texts: 10.0.0.10 is higher than 10.0.0.5.
    assert_eq!(hear(&mut machine, now, [10, 0, 0, 10], 100, ms(1000))[0], Step::Release);
}

#[test]
fn a_master_says_that_it_is_one_when_another_one_leaves() {
    let (mut machine, now) = master(settings(100));
    assert_eq!(hear(&mut machine, now + ms(300), HIGHER, 0, ms(1000)), [Step::Advertise(100)]);
    assert_eq!(machine.next(), Some(now + ms(1300)));
}

#[test]
fn however_often_a_master_is_provoked_it_answers_a_few_times() {
    let (mut machine, now) = master(settings(100));
    let mut answers = 0;
    for us in 0..100_000u64 {
        let now = now + Duration::from_micros(us * 100);
        let priority = (us % 100) as u8;
        answers += hear(&mut machine, now, HIGHER, priority, ms(1000)).iter().filter(|s| matches!(s, Step::Advertise(_))).count();
        answers += machine.tick(now).len();
    }
    // Ten seconds.
    assert!((10..=41).contains(&answers), "{answers}");
    assert_eq!(machine.phase(), Phase::Master);
}

/// Another router says a hundred times a second that it is the best, and that it leaves.
#[test]
fn the_address_does_not_go_to_and_fro_at_the_pace_of_another_router() {
    let (mut machine, start) = master(settings(100));
    let mut taken = 0;
    for n in 0..1000 {
        let now = start + ms(10 * n);
        hear(&mut machine, now, HIGHER, 254, ms(10));
        hear(&mut machine, now, HIGHER, 0, ms(10));
        taken += machine.tick(now + ms(9)).iter().filter(|s| **s == Step::Take).count();
    }
    assert!((9..=10).contains(&taken), "{taken} times in ten seconds");
    // One that is as quick and dies is replaced as quickly, for it was the master for longer than that.
    let (mut machine, start) = master(settings(100));
    hear(&mut machine, start, HIGHER, 200, ms(10));
    let now = start + ms(1000);
    hear(&mut machine, now, HIGHER, 200, ms(10));
    assert_eq!(wait(&machine, now), Duration::from_nanos(36_093_750));
}

#[test]
fn whoever_is_stopped_says_so_and_has_no_addresses() {
    let (mut machine, _) = master(settings(100));
    assert_eq!(machine.stop(), [Step::Advertise(0), Step::Release, Step::Now(Phase::Initialize, Why::Stopped)]);
    assert!(machine.stop().is_empty());
    assert_eq!(machine.next(), None);
    let (mut machine, _) = backup(settings(100));
    assert_eq!(machine.stop(), [Step::Now(Phase::Initialize, Why::Stopped)]);
}

#[test]
fn whoever_leaves_serves_until_another_one_does() {
    let (mut machine, now) = master(settings(100));
    assert_eq!(machine.leave(now, ms(1500)), [Step::Advertise(0)]);
    assert_eq!((machine.phase(), machine.is_leaving()), (Phase::Master, true));
    assert!(machine.tick(now + ms(1000)).is_empty(), "it does not speak any more");
    assert!(hear(&mut machine, now + ms(100), HIGHER, 0, ms(1000)).is_empty(), "this one is no master");
    // Whatever its priority is.
    assert_eq!(hear(&mut machine, now + ms(600), LOWER, 1, ms(1000)), [Step::Release, Step::Now(Phase::Initialize, Why::Relieved(LOWER.into()))]);

    let (mut machine, now) = master(settings(100));
    machine.leave(now, ms(1500));
    assert_eq!(machine.next(), Some(now + ms(1500)));
    assert_eq!(machine.tick(now + ms(1500)), [Step::Release, Step::Now(Phase::Initialize, Why::Unrelieved)]);
    // In a hurry.
    let (mut machine, now) = master(settings(100));
    machine.leave(now, ms(1500));
    assert_eq!(machine.stop()[0], Step::Release);
    // A backup has nothing to wait for.
    let (mut machine, now) = backup(settings(100));
    assert_eq!(machine.leave(now, ms(1500)), [Step::Now(Phase::Initialize, Why::Stopped)]);
}

#[test]
fn whoever_takes_no_part_does_nothing() {
    let mut machine = Machine::new(settings(100));
    let now = Instant::now();
    for priority in [0, 1, 100, 255] {
        assert!(hear(&mut machine, now, HIGHER, priority, ms(1000)).is_empty());
    }
    assert!(machine.tick(now + ms(100_000)).is_empty());
    assert!(machine.leave(now, ms(1500)).is_empty());
    assert_eq!((machine.phase(), machine.next()), (Phase::Initialize, None));
}

#[test]
fn a_master_with_a_new_priority_says_so_at_once_and_stays() {
    let (mut machine, now) = master(settings(100));
    let now = now + ms(200);
    machine.change(settings(50), now);
    assert_eq!(machine.tick(now), [Step::Advertise(50)]);
    assert_eq!(machine.phase(), Phase::Master);
    // The same settings change nothing.
    machine.change(settings(50), now + ms(100));
    assert!(machine.tick(now + ms(100)).is_empty());
}
