//! Sampling sequences, as HAProxy's per-logger cursor produces them: the Nth message
//! (1-based, counted modulo the sample size) is sent when N is inside the current range.

use uniproxy_syslog::{SampleSpec, Sampler};

fn pattern(spec: &str, messages: usize) -> String {
    let sampler = Sampler::new(SampleSpec::parse(spec).expect("valid sample spec"));
    (0..messages)
        .map(|_| if sampler.admit() { 'T' } else { 'F' })
        .collect()
}

#[test]
fn sample_1_3_4_of_5_sends_positions_1_3_4() {
    assert_eq!(pattern("1,3-4:5", 15), "TFTTFTFTTFTFTTF");
}

#[test]
fn single_position_of_four() {
    assert_eq!(pattern("2:4", 8), "FTFFFTFF");
}

#[test]
fn full_range_sends_everything() {
    assert_eq!(pattern("1-3:3", 9), "TTTTTTTTT");
}

#[test]
fn last_position_of_five() {
    assert_eq!(pattern("5:5", 10), "FFFFTFFFFT");
}

#[test]
fn ranges_out_of_order_in_the_spec_are_sorted() {
    assert_eq!(pattern("4,1:4", 8), "TFFTTFFT");
}

#[test]
fn long_run_admits_exactly_the_range_share() {
    // ranges 1, 3-4, 6 of 7: four admitted per period of seven.
    let sampler = Sampler::new(SampleSpec::parse("1,3-4,6:7").unwrap());
    let admitted = (0..7_000).filter(|_| sampler.admit()).count();
    assert_eq!(admitted, 4_000);
}

#[test]
fn sampler_is_shareable_across_threads() {
    let sampler = std::sync::Arc::new(Sampler::new(SampleSpec::parse("1-2:4").unwrap()));
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let s = sampler.clone();
            std::thread::spawn(move || (0..1_000).filter(|_| s.admit()).count())
        })
        .collect();
    let total: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
    // 4000 messages over a period of 4 with 2 admitted each time: exactly half.
    assert_eq!(total, 2_000);
}
