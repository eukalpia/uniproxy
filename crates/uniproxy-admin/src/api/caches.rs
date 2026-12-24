//! `show cache`. Every thread has caches of its own, and tells what is in them when it is asked.

use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use uniproxy_cache::{Dump, dump_mine};

/// The most entries in an answer.
const MOST: usize = 1000;

pub(super) async fn show() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let of_threads = uniproxy_core::ask_threads(move || dump_mine(now, MOST)).await;
    render(of_threads.into_iter().flatten())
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
