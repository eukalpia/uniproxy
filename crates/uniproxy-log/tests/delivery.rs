//! End-to-end delivery through a real file sink.

use std::fs;
use std::path::PathBuf;

use uniproxy_log::{LogOptions, Logger, Sink};

fn tmp_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.log", std::process::id()))
}

#[test]
fn four_producers_100k_lines_arrive_exactly_once_in_order() {
    const THREADS: u64 = 4;
    const LINES: u64 = 100_000;

    let path = tmp_path("delivery-4x100k");
    let _ = fs::remove_file(&path);
    // The ring holds every line of a producer, so nothing may be dropped
    // regardless of how far the writer lags.
    let opts = LogOptions {
        ring_bytes_per_thread: 8 << 20,
        ..LogOptions::default()
    };
    let logger = Logger::try_start(Sink::File(path.clone()), opts).unwrap();

    let workers: Vec<_> = (0..THREADS)
        .map(|t| {
            let h = logger.handle();
            std::thread::spawn(move || {
                for seq in 0..LINES {
                    h.log(|lb| {
                        lb.push_str("t=");
                        lb.push_u64(t);
                        lb.push_str(" seq=");
                        lb.push_u64(seq);
                    });
                }
                h.dropped()
            })
        })
        .collect();
    let dropped: Vec<u64> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    drop(logger);

    assert_eq!(dropped, vec![0; THREADS as usize]);
    let text = fs::read_to_string(&path).unwrap();
    let _ = fs::remove_file(&path);

    let mut per_thread: Vec<Vec<u64>> = vec![Vec::new(); THREADS as usize];
    let mut total = 0u64;
    for line in text.lines() {
        total += 1;
        let rest = line.strip_prefix("t=").expect("line starts with t=");
        let (t, seq) = rest.split_once(" seq=").expect("line has seq=");
        per_thread[t.parse::<usize>().unwrap()].push(seq.parse().unwrap());
    }
    assert_eq!(total, THREADS * LINES, "every line arrives exactly once");
    for (t, seqs) in per_thread.iter().enumerate() {
        assert!(
            seqs.iter().copied().eq(0..LINES),
            "thread {t}: lines are out of order, missing or duplicated"
        );
    }
}

#[test]
fn dropping_logger_flushes_everything() {
    const LINES: u64 = 10_000;

    let path = tmp_path("drop-flush");
    let _ = fs::remove_file(&path);
    let logger = Logger::try_start(Sink::File(path.clone()), LogOptions::default()).unwrap();
    let h = logger.handle();
    for seq in 0..LINES {
        h.log(|lb| {
            lb.push_str("seq=");
            lb.push_u64(seq);
        });
    }
    assert_eq!(h.dropped(), 0);
    // No sleep and no explicit flush: dropping the logger must drain and flush.
    drop(logger);

    let text = fs::read_to_string(&path).unwrap();
    let _ = fs::remove_file(&path);
    assert_eq!(text.lines().count() as u64, LINES);
    assert!(
        text.lines()
            .enumerate()
            .all(|(i, l)| l == format!("seq={i}"))
    );
}

#[test]
fn nested_log_on_same_handle_is_dropped_not_interleaved() {
    let logger = Logger::try_start(Sink::Discard, LogOptions::default()).unwrap();
    let h = logger.handle();
    h.log(|lb| {
        lb.push_str("outer");
        h.log(|inner| inner.push_str("inner"));
        lb.push_str(" end");
    });
    assert_eq!(h.dropped(), 1);
}
