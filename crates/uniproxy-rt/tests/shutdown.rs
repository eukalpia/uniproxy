//! Separate test binary: the shutdown flag is process-wide and never resets.

use std::time::{Duration, Instant};

use uniproxy_rt::{self as rt, Runtime};

#[test]
fn begin_shutdown_from_another_thread_wakes_every_loop() {
    let t = Instant::now();
    let signaller = std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(100));
        rt::begin_shutdown();
    });
    Runtime::new(3)
        .run(|_| async {
            rt::wait_shutdown().await;
            assert!(rt::shutdown_requested());
        })
        .unwrap();
    signaller.join().unwrap();
    let e = t.elapsed();
    assert!(e >= Duration::from_millis(90) && e < Duration::from_secs(2), "{e:?}");
    // Already set: waiting again completes immediately.
    rt::block_on(rt::wait_shutdown());
}
