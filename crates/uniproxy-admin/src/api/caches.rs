//! `show cache`, `clear cache` and what `/metrics` tells of the caches on the disk. Every thread has
//! caches of its own, and tells what is in them when it is asked; that on the disk is one for all.

use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use uniproxy_cache::disk::{self, DiskStats};
use uniproxy_cache::{Dump, Status, clear_mine, dump_mine, requests};

/// The most entries in an answer.
const MOST: usize = 1000;

pub(super) async fn show() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let of_threads = uniproxy_core::ask_threads(move || dump_mine(now, MOST)).await;
    let mut out = render(of_threads.into_iter().flatten());
    for (site, ended) in requests() {
        let of: Vec<String> = Status::ALL.iter().zip(ended).map(|(status, n)| format!("{}:{n}", status.as_str().to_ascii_lowercase())).collect();
        let _ = writeln!(out, "# {site} requests {}", of.join(", "));
    }
    for disk in disk::all() {
        let DiskStats { hits, misses, stored, given_up, evicted, files, bytes, size, loading } = disk.stats();
        let _ = write!(out, "{} (disk, files:{files}, bytes:{bytes}, size:{size}, hits:{hits}, misses:{misses}", disk.name());
        let _ = writeln!(out, ", stored:{stored}, given up:{given_up}, evicted:{evicted}{})", if loading { ", loading" } else { "" });
    }
    out
}

/// Empties the caches of all threads and those on the disk, or those of `site`.
pub(super) async fn clear(site: Option<String>) -> Result<String, String> {
    let named = site.clone();
    let of_threads = uniproxy_core::ask_threads(move || clear_mine(named.as_deref())).await;
    let mut found = of_threads.iter().any(Option::is_some);
    let mut out = format!("{} entries in memory", of_threads.into_iter().flatten().sum::<usize>());
    let disks = disk::all().into_iter().filter(|disk| site.as_deref().is_none_or(|site| site == disk.name()));
    let cleared: Vec<(usize, u64)> = disks.map(|disk| disk.clear()).collect();
    if !cleared.is_empty() {
        found = true;
        let (files, bytes) = cleared.iter().fold((0, 0), |(files, bytes), one| (files + one.0, bytes + one.1));
        let _ = write!(out, ", {files} files of {bytes} bytes on the disk");
    }
    if found { Ok(out + "\n") } else { Err("No such cache.".to_owned()) }
}

/// One metric: its name, its type, what it tells, and where that is.
type Family = (&'static str, &'static str, &'static str, fn(&DiskStats) -> u64);

const FAMILIES: [Family; 8] = [
    ("files", "gauge", "Answers in the cache on the disk", |s| s.files as u64),
    ("bytes", "gauge", "What they take on the disk", |s| s.bytes),
    ("limit_bytes", "gauge", "What they may take", |s| s.size),
    ("hits_total", "counter", "Requests answered from the disk", |s| s.hits),
    ("misses_total", "counter", "Requests for what was not on the disk", |s| s.misses),
    ("stored_total", "counter", "Answers stored on the disk", |s| s.stored),
    ("given_up_total", "counter", "Answers not stored because the disk was too slow, full or broken", |s| s.given_up),
    ("evicted_total", "counter", "Answers removed to make room for others", |s| s.evicted),
];

/// Nothing if there is no cache.
pub(crate) fn prometheus(out: &mut String) {
    let sites = requests();
    if !sites.is_empty() {
        let _ = writeln!(out, "# HELP uniproxy_cache_requests_total Requests by what the cache has done for them\n# TYPE uniproxy_cache_requests_total counter");
    }
    for (site, ended) in sites {
        for (status, n) in Status::ALL.iter().zip(ended) {
            let _ = writeln!(out, "uniproxy_cache_requests_total{{site=\"{site}\",status=\"{}\"}} {n}", status.as_str().to_ascii_lowercase());
        }
    }
    let all: Vec<_> = disk::all().into_iter().map(|disk| (disk.name().to_owned(), disk.stats())).collect();
    if all.is_empty() {
        return;
    }
    for (name, kind, help, of) in FAMILIES {
        let _ = writeln!(out, "# HELP uniproxy_cache_disk_{name} {help}\n# TYPE uniproxy_cache_disk_{name} {kind}");
        for (site, stats) in &all {
            // (A site is named by its host: there is nothing in it to be escaped.)
            let _ = writeln!(out, "uniproxy_cache_disk_{name}{{site=\"{site}\"}} {}", of(stats));
        }
    }
}

/// As HAProxy, but where it shows the addresses of its memory, there are numbers here.
fn render(caches: impl Iterator<Item = (String, Dump)>) -> String {
    let (mut out, mut left, mut all) = (String::new(), MOST, true);
    for (n, (name, cache)) in (1..).zip(caches) {
        let _ = writeln!(out, "{n:#x}: {name} (shctx:{n:#x}, available blocks:{})", cache.blocks_free);
        all &= !cache.truncated && cache.entries.len() <= left;
        for (n, e) in (1..).zip(cache.entries.iter().take(left)) {
            let _ = write!(out, "{n:#x} hash:{} vary:{:#018x} type:full ", e.hash, e.vary);
            let _ = writeln!(out, "size:{} ({} blocks), refcount:{}, expire:{}", e.size, e.blocks, e.refcount, e.expire);
        }
        left -= cache.entries.len().min(left);
    }
    if !all {
        let _ = writeln!(out, "# not every entry is shown: an answer holds at most {MOST}");
    }
    out
}
