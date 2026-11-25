//! Benchmark of the access-log hot path: `cargo test -p uniproxy-rules --release --test
//! logfmt_bench -- --ignored --nocapture`.
//!
//! Renders `option httplog` one million times into one reused buffer, reports ns per line and
//! asserts that no line allocates.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use common::log::Info;
use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::TestCtx;
use uniproxy_rules::LogFmt;
use uniproxy_rules::logfmt::builtin::HTTPLOG;

struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[test]
#[ignore]
fn httplog_one_million_lines() {
    const LINES: usize = 1_000_000;
    let fmt = LogFmt::compile(HTTPLOG, &AclSet::new(), false).expect("option httplog compiles");
    let info = Info::http_example();
    let ctx = TestCtx::get("/index.html");
    let mut scratch = Scratch::default();
    let mut out = Vec::with_capacity(512);

    // Warm up: the first line may grow the buffer; afterwards it never does.
    fmt.render_log(&ctx, &info, &mut scratch, &mut out);
    let expected_len = out.len();

    let before = ALLOCS.load(Ordering::Relaxed);
    let start = Instant::now();
    let mut sink = 0usize;
    for _ in 0..LINES {
        out.clear();
        fmt.render_log(&ctx, &info, &mut scratch, &mut out);
        sink = sink.wrapping_add(out.len());
    }
    let elapsed = start.elapsed();
    let allocs = ALLOCS.load(Ordering::Relaxed) - before;

    assert_eq!(sink, expected_len * LINES);
    println!(
        "option httplog: {:.1} ns/line over {LINES} lines ({expected_len} bytes each), {allocs} allocations in the loop",
        elapsed.as_nanos() as f64 / LINES as f64
    );
    assert_eq!(allocs, 0, "the access-log hot path must not allocate");
}
