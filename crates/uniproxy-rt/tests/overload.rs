//! Separate binary: the overload level is process-wide.

use std::time::{Duration, Instant};

use uniproxy_rt::overload::{self, Level};
use uniproxy_rt::{self as rt, Runtime};

#[test]
fn a_stalled_loop_raises_the_level_and_it_falls_back_after_a_calm_second() {
    Runtime::new(2)
        .run(|ctx| async move {
            if ctx.index != 0 {
                return;
            }
            rt::sleep(Duration::from_millis(250)).await;
            assert_eq!(overload::level(), Level::Normal);
            // A CPU-bound stall of this thread's loop (what a too-heavy task does).
            std::thread::sleep(Duration::from_millis(700));
            rt::sleep(Duration::from_millis(150)).await;
            assert_eq!(overload::level(), Level::Overload, "lag {:?}", overload::max_lag());
            let t = Instant::now();
            while overload::level() != Level::Normal {
                assert!(t.elapsed() < Duration::from_secs(3), "never calmed down");
                rt::sleep(Duration::from_millis(50)).await;
            }
            assert!(t.elapsed() >= Duration::from_millis(900), "hysteresis: {:?}", t.elapsed());
        })
        .unwrap();
}

/// The watchdog aborts a process whose loop is stuck: run in a child process (this test binary
/// re-executed with a marker), since abort cannot be caught.
#[test]
fn the_watchdog_aborts_a_process_with_a_stuck_loop() {
    if std::env::var("UNIPROXY_TEST_STUCK").is_ok() {
        Runtime::new(1)
            .run(|_| async {
                rt::sleep(Duration::from_millis(200)).await;
                std::thread::sleep(Duration::from_secs(30)); // stuck
            })
            .unwrap();
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let t = Instant::now();
    let out = std::process::Command::new(exe)
        .args(["overload::the_watchdog_aborts_a_process_with_a_stuck_loop", "--exact", "--nocapture"])
        .env("UNIPROXY_TEST_STUCK", "1")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the stuck process exited normally");
    assert!(err.contains("watchdog"), "{err}");
    let e = t.elapsed();
    assert!(e >= Duration::from_secs(10) && e < Duration::from_secs(20), "{e:?}");
}

/// A loop that works about half of the time says so, and one that has nothing to do too.
#[test]
fn the_idle_part_of_a_loop_is_measured() {
    Runtime::new(2)
        .run(|ctx| async move {
            let began = Instant::now();
            let (mut worked, mut least) = (Duration::ZERO, 100);
            while began.elapsed() < Duration::from_millis(2_200) {
                if ctx.index == 0 {
                    let work = Instant::now();
                    while work.elapsed() < Duration::from_millis(20) {
                        std::hint::spin_loop();
                    }
                    worked += work.elapsed();
                }
                rt::sleep(Duration::from_millis(20)).await;
                least = least.min(overload::idle_here());
            }
            let expected = 100 - (worked.as_millis() * 100 / began.elapsed().as_millis()) as i32;
            // Half a second of a busy machine may differ much from the two seconds around it.
            match ctx.index {
                0 => assert!((i32::from(least) - expected).abs() <= 25 && overload::idle() < 100, "{least} of {expected}"),
                _ => assert!(least >= 80, "{least}"),
            }
        })
        .unwrap();
}
