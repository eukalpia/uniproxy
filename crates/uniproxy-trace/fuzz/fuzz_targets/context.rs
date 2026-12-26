#![no_main]

use libfuzzer_sys::fuzz_target;
use uniproxy_trace::context::{parse_traceparent, traceparent, tracestate};

// The two fields, each line of the input a field of its own for `tracestate`.
fuzz_target!(|data: &[u8]| {
    if let Some(p) = parse_traceparent(data) {
        let written = traceparent(&p.trace_id, &p.span_id, p.sampled());
        assert_eq!(&written[3..52], &data[3..52]);
        assert!(parse_traceparent(&written).is_some());
    }
    if let Some(state) = tracestate(data.split(|&b| b == b'\n')) {
        assert!(tracestate(std::iter::once(state.as_slice())).is_some());
    }
});
