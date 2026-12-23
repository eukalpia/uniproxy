//! Evaluation benchmarks. They are `#[ignore]`d: run with
//! `cargo test -p uniproxy-acl --release --test all -- bench:: --ignored --nocapture`.

use std::borrow::Cow;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

use uniproxy_acl::cond::{AclSet, Registry};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::{Ctx, TestCtx};
use uniproxy_acl::fetch::{ArgSpec, FetchDef};
use uniproxy_acl::sample::{Arg, Kind, Sample};

fn f_path<'c>(ctx: &'c dyn Ctx, _: &[Arg]) -> Option<Sample<'c>> {
    let u = ctx.url()?;
    let end = u.iter().position(|&c| c == b'?').unwrap_or(u.len());
    Some(Sample::Str(Cow::Borrowed(&u[..end])))
}

fn f_hdr<'c>(ctx: &'c dyn Ctx, args: &[Arg]) -> Option<Sample<'c>> {
    let Arg::Str(name) = args.first()? else { return None };
    for i in 0..ctx.req_header_count() {
        let (n, v) = ctx.req_header(i)?;
        if n.eq_ignore_ascii_case(name.as_bytes()) {
            return Some(Sample::Str(Cow::Borrowed(v)));
        }
    }
    None
}

static PATH: FetchDef = FetchDef { name: "path", args: ArgSpec::None, out: Kind::Str, f: f_path, each: None };
static HDR: FetchDef = FetchDef { name: "hdr", args: ArgSpec::Some { min: 1, max: 1 }, out: Kind::Str, f: f_hdr, each: None };

fn report(label: &str, iterations: u32, mut f: impl FnMut() -> bool) {
    // Warm up, then time a fixed number of evaluations.
    let mut sink = 0u32;
    for _ in 0..iterations / 10 {
        sink += u32::from(black_box(f()));
    }
    let start = Instant::now();
    for _ in 0..iterations {
        sink += u32::from(black_box(f()));
    }
    let elapsed = start.elapsed();
    black_box(sink);
    let ns = elapsed.as_nanos() as f64 / f64::from(iterations);
    println!("{label}: {ns:.1} ns/eval ({iterations} evals)");
}

#[test]
#[ignore = "benchmark"]
fn bench_condition_path_and_header() {
    let reg = Registry::new().with_fetch(&PATH).with_fetch(&HDR);
    let mut set = AclSet::with_registry(reg);
    set.add_line("acl api path_beg /api /static").unwrap();
    set.add_line("acl host hdr(host) -i example.com").unwrap();
    let cond = set.condition("api || host").unwrap();
    let ctx = TestCtx::get("/static/app.js?v=3").header("host", "EXAMPLE.com");
    let mut scratch = Scratch::default();
    report("path_beg /api /static || hdr(host) -i example.com", 2_000_000, || cond.eval(&ctx, &mut scratch));
    let miss = TestCtx::get("/other").header("host", "other.test");
    report("same condition, miss path", 2_000_000, || cond.eval(&miss, &mut scratch));
}

#[test]
#[ignore = "benchmark"]
fn bench_map_str_1000_entries() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bench");
    std::fs::create_dir_all(&dir).unwrap();
    let text: String = (0..1000).map(|i| format!("host{i}.example.com backend{i}\n")).collect();
    std::fs::write(dir.join("hosts.map"), text).unwrap();
    let reg = Registry::new().with_fetch(&HDR);
    let set = AclSet::with_registry(reg).with_base_dir(&dir);
    let expr = set.expr("hdr(x),map_str(hosts.map,none)").unwrap();
    let ctx = TestCtx::get("/").header("x", "host777.example.com");
    let mut scratch = Scratch::default();
    report("map_str lookup, 1000 entries, hit", 1_000_000, || expr.eval(&ctx, &mut scratch).is_some());
    let miss = TestCtx::get("/").header("x", "nothere.test");
    report("map_str lookup, 1000 entries, miss", 1_000_000, || expr.eval(&miss, &mut scratch).is_some());
}
