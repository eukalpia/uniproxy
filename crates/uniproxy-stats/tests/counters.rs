//! Hot-path counters: exact totals under contention, gauges, rates, claims,
//! server state, histograms through the public API.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use uniproxy_stats::{ClaimError, RegistryBuilder, ServerState};

const THREADS: usize = 8;
const PER_THREAD: u64 = 1_000_000;

#[test]
fn eight_threads_million_increments_exact_totals() {
    let mut b = RegistryBuilder::new();
    let fe = b.frontend("site");
    let reg = b.build(THREADS).expect("registry");

    std::thread::scope(|s| {
        for t in 0..THREADS {
            let reg = &reg;
            s.spawn(move || {
                let ts = reg.thread(t).expect("claim");
                let f = ts.frontend(fe);
                for _ in 0..PER_THREAD {
                    f.request(0);
                    f.bytes_in(1);
                    f.bytes_out(2);
                }
            });
        }
    });

    let snap = reg.snapshot(0);
    let site = &snap.frontends[0];
    let total = THREADS as u64 * PER_THREAD;
    assert_eq!(site.requests_total, total);
    assert_eq!(site.bytes_in, total);
    assert_eq!(site.bytes_out, 2 * total);
}

#[test]
fn gauges_go_up_and_down_across_threads() {
    let mut b = RegistryBuilder::new();
    let be = b.backend("pool");
    let reg = b.build(2).expect("registry");
    let srv = &*reg.add_server(be, "s1", false, ServerState::default()).unwrap();

    // Thread 0 opens 1000 sessions, thread 1 closes 400 of them: the total is
    // 600 even though thread 1's own slot goes negative.
    std::thread::scope(|s| {
        let reg = &reg;
        s.spawn(move || {
            let ts = reg.thread(0).expect("claim");
            for _ in 0..1000 {
                ts.server(srv).session_opened(0);
            }
        });
        s.spawn(move || {
            let ts = reg.thread(1).expect("claim");
            for _ in 0..400 {
                ts.server(srv).session_closed();
            }
        });
    });

    let snap = reg.snapshot(0);
    assert_eq!(snap.servers[0].traffic.sessions_current, 600);
    assert_eq!(snap.servers[0].traffic.sessions_total, 1000);
    // The backend aggregates its own slots, which were never touched.
    assert_eq!(snap.backends[0].traffic.sessions_current, 0);
}

#[test]
fn frontend_connection_gauge_returns_to_zero() {
    let mut b = RegistryBuilder::new();
    let fe = b.frontend("site");
    let reg = b.build(1).expect("registry");
    let ts = reg.thread(0).expect("claim");
    let f = ts.frontend(fe);
    for i in 0..10 {
        f.connection_opened(i);
    }
    for _ in 0..4 {
        f.connection_closed();
    }
    let snap = reg.snapshot(10);
    assert_eq!(snap.frontends[0].connections_current, 6);
    assert_eq!(snap.frontends[0].connections_total, 10);
}

#[test]
fn snapshot_during_writes_is_monotonic_and_never_panics() {
    let mut b = RegistryBuilder::new();
    let fe = b.frontend("site");
    let be = b.backend("pool");
    let reg = b.build(4).expect("registry");
    let srv = &*reg.add_server(be, "s1", false, ServerState::default()).unwrap();
    let done = AtomicBool::new(false);

    std::thread::scope(|s| {
        for t in 0..3 {
            let reg = &reg;
            let done = &done;
            s.spawn(move || {
                let ts = reg.thread(t).expect("claim");
                let f = ts.frontend(fe);
                let sv = ts.server(srv);
                let mut i: u64 = 0;
                while !done.load(Ordering::Relaxed) {
                    f.request(i);
                    f.response(200 + (i % 3) as u16 * 100);
                    sv.request(i);
                    sv.connect_time(Duration::from_micros(i % 70_000_000));
                    i += 1;
                }
            });
        }

        let mut prev_req = 0u64;
        let mut prev_resp = 0u64;
        let mut prev_hist = 0u64;
        for _ in 0..300 {
            let snap = reg.snapshot(1_000);
            let req = snap.frontends[0].requests_total;
            let resp: u64 = snap.frontends[0].responses.iter().sum();
            let hist = snap.servers[0].traffic.connect_time.count();
            assert!(req >= prev_req, "requests went backwards");
            assert!(resp >= prev_resp, "responses went backwards");
            assert!(hist >= prev_hist, "histogram count went backwards");
            prev_req = req;
            prev_resp = resp;
            prev_hist = hist;
        }
        done.store(true, Ordering::Relaxed);
    });
}

#[test]
fn thread_claims_are_exclusive_and_released_on_drop() {
    let mut b = RegistryBuilder::new();
    b.frontend("site");
    let reg = b.build(2).expect("registry");

    let first = reg.thread(0).expect("first claim");
    assert_eq!(reg.thread(0).err(), Some(ClaimError::AlreadyClaimed(0)));
    assert_eq!(reg.thread(2).err(), Some(ClaimError::OutOfRange(2)));
    drop(first);
    assert!(reg.thread(0).is_ok());
}

#[test]
fn builder_rejects_bad_input() {
    use uniproxy_stats::BuildError;

    let mut b = RegistryBuilder::new();
    b.frontend("a");
    b.frontend("a");
    assert!(matches!(b.build(1), Err(BuildError::DuplicateFrontend(name)) if name == "a"));

    let mut b = RegistryBuilder::new();
    let be = b.backend("pool");
    let reg = b.build(1).unwrap();
    let add = |backup| reg.add_server(be, "s", backup, ServerState::default());
    assert!(add(false).is_ok());
    assert!(matches!(add(true), Err(BuildError::DuplicateServer { .. })));

    let b = RegistryBuilder::new();
    assert!(matches!(b.build(0), Err(BuildError::NoThreads)));
}

#[test]
fn a_snapshot_shows_the_state_of_the_servers() {
    let mut b = RegistryBuilder::new();
    let be = b.backend("pool");
    let reg = b.build(1).expect("registry");
    let s1 = reg.add_server(be, "s1", false, ServerState::default()).unwrap();

    // Initially up, weight 1, last change at startup.
    let snap = reg.snapshot(5_000);
    assert!(snap.servers[0].up);
    assert_eq!((snap.servers[0].weight, snap.servers[0].last_change_secs), (1, 5));

    let state = ServerState { id: 1, up: false, weight: 7, check_failures: 2, down_transitions: 1, last_change_ms: 6_000, ..ServerState::default() };
    s1.set_state(state);
    let snap = reg.snapshot(9_000);
    let srv = &snap.servers[0];
    assert!(!srv.up);
    assert_eq!((srv.weight, srv.check_failures, srv.down_transitions, srv.last_change_secs), (7, 2, 1, 3));
    assert_eq!((snap.backends[0].servers, snap.backends[0].servers_up), (1, 0));
}

#[test]
fn request_rate_is_a_sliding_one_second_window() {
    let mut b = RegistryBuilder::new();
    let fe = b.frontend("site");
    let reg = b.build(2).expect("registry");
    let a = reg.thread(0).expect("claim");
    let c = reg.thread(1).expect("claim");

    // 10 events on each of two threads at t=0: 20 events in the window.
    for _ in 0..10 {
        a.frontend(fe).request(0);
        c.frontend(fe).request(0);
    }
    assert_eq!(reg.snapshot(500).frontends[0].requests_rate, 20);
    // Half a second later the window has slid to weight 0.5.
    assert_eq!(reg.snapshot(1_500).frontends[0].requests_rate, 10);
    // Two seconds after the events the window is empty.
    assert_eq!(reg.snapshot(2_500).frontends[0].requests_rate, 0);
}

#[test]
fn histogram_quantiles_from_snapshot() {
    let mut b = RegistryBuilder::new();
    let be = b.backend("pool");
    let reg = b.build(2).expect("registry");
    let srv = &*reg.add_server(be, "s1", false, ServerState::default()).unwrap();
    let a = reg.thread(0).expect("claim");
    let c = reg.thread(1).expect("claim");

    for _ in 0..50 {
        a.server(srv).total_time(Duration::from_micros(1_500));
        c.server(srv).total_time(Duration::from_micros(1_500));
    }
    let snap = reg.snapshot(0);
    let h = &snap.servers[0].traffic.total_time;
    assert_eq!(h.count(), 100);
    assert_eq!(h.quantile(0.5), Some(Duration::from_micros(1_500)));
    assert_eq!(snap.backends[0].traffic.total_time.count(), 0);
}

/// The most open at once is kept per thread: it does not fall when the sessions close, and a
/// session that ends on another thread than it began on does not make it negative.
#[test]
fn the_most_open_at_once_is_kept_and_survives_closes() {
    let mut b = RegistryBuilder::new();
    let fe = b.frontend("site");
    let be = b.backend("pool");
    let reg = b.build(2).expect("registry");
    let (t0, t1) = (reg.thread(0).expect("claim"), reg.thread(1).expect("claim"));
    for _ in 0..3 {
        t0.frontend(fe).connection_opened(0);
        t0.backend(be).session_opened(0);
    }
    t0.frontend(fe).connection_closed();
    t0.backend(be).session_closed();
    t1.backend(be).session_closed(); // ended on the other thread
    t1.frontend(fe).connection_closed();
    let snap = reg.snapshot(0);
    assert_eq!(snap.frontends[0].connections_current, 1);
    assert_eq!(snap.frontends[0].connections_max, 3);
    assert_eq!(snap.backends[0].traffic.sessions_max, 3);
}

/// `clear counters all` starts the maxima again from what is open: the threads write nothing
/// for it, and the next opening raises the maximum from there.
#[test]
fn clearing_starts_the_maxima_from_what_is_open() {
    let mut b = RegistryBuilder::new();
    let fe = b.frontend("site");
    let be = b.backend("pool");
    let reg = b.build(2).expect("registry");
    let (t0, t1) = (reg.thread(0).expect("claim"), reg.thread(1).expect("claim"));
    for _ in 0..3 {
        t0.frontend(fe).connection_opened(0);
        t0.backend(be).session_opened(0);
    }
    t0.frontend(fe).connection_closed();
    t0.backend(be).session_closed();
    t0.frontend(fe).connection_closed();
    t0.backend(be).session_closed();
    assert_eq!(reg.snapshot(0).frontends[0].connections_max, 3);
    reg.clear_all();
    let after = reg.snapshot(0);
    assert_eq!(after.frontends[0].connections_max, 1, "the one still open");
    assert_eq!(after.backends[0].traffic.sessions_max, 1);
    t1.frontend(fe).connection_opened(0);
    t1.frontend(fe).connection_opened(0);
    assert_eq!(reg.snapshot(0).frontends[0].connections_max, 3, "1 on thread 0 plus 2 on thread 1");
}

/// `rate_max` is the highest rate seen; after a clear it is the rate now.
#[test]
fn the_highest_rate_is_kept_until_it_is_cleared() {
    let mut b = RegistryBuilder::new();
    let fe = b.frontend("site");
    let reg = b.build(1).expect("registry");
    let t = reg.thread(0).expect("claim");
    for _ in 0..10 {
        t.frontend(fe).connection_opened(0);
    }
    assert_eq!(reg.snapshot(0).frontends[0].connections_rate_max, 10);
    // The window has passed: the rate is 0 now, the highest is still 10.
    assert_eq!(reg.snapshot(5_000).frontends[0].connections_rate_max, 10);
    reg.clear_maxima();
    assert_eq!(reg.snapshot(5_000).frontends[0].connections_rate_max, 0);
}
