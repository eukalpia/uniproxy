//! The `run` block of the output: the name and the text of this node, and the account and the
//! limits the process runs with.

use std::fmt::Write;

use super::quote;
use crate::interp::stop::Spread;
use crate::routes::Built;
use crate::time::format_ms;

pub(super) fn run(out: &mut String, built: &Built) {
    let payload = built.max_payload.map(|bytes| format!("max_payload: {bytes}b"));
    let timeout = built.stats.timeout.map(|ms| format!("session_timeout: {}", quote(&format_ms(ms))));
    let api: Vec<String> = payload.into_iter().chain(timeout).collect();
    if !api.is_empty() {
        let _ = writeln!(out, "api: {{ {} }}", api.join(", "));
    }
    let p = &built.process;
    let mut lines: Vec<String> = Vec::new();
    if let Some(n) = &built.node {
        lines.push(format!("  node: {}", quote(n)));
    }
    if let Some(t) = &built.description {
        lines.push(format!("  description: {}", quote(t)));
    }
    if let Some(key) = built.anon_key {
        lines.push(format!("  anon_key: {key}"));
    }
    lines.extend(built.run_lines.iter().map(|(key, value)| format!("  {key}: {value}")));
    if let Some(id) = &built.worker_id {
        lines.push(format!("  worker_id: {}", quote(id)));
    }
    if let Some((u, _)) = &p.user {
        lines.push(format!("  user: {}", quote(u)));
    }
    if let Some((g, _)) = &p.group {
        lines.push(format!("  group: {}", quote(g)));
    }
    if let Some((dir, _)) = &p.chroot {
        lines.push(format!("  chroot: {}", quote(dir)));
    }
    if let Some((n, _)) = p.max_open_files {
        lines.push(format!("  max_open_files: {n}"));
    }
    if let Some((n, _)) = p.open_files_hard {
        lines.push(format!("  open_files_hard: {n}"));
    }
    if let Some((n, _)) = p.max_reloads {
        lines.push(format!("  mworker_max_reloads: {n}"));
    }
    if let Some((true, _)) = p.strict_limits {
        lines.push("  strict_limits: true".to_string());
    }
    if let Some(ms) = built.stop.hard() {
        lines.push(format!("  hard_stop_after: {}", quote(&format_ms(ms))));
    }
    match built.stop.spread {
        Some(Spread::Over(ms)) => lines.push(format!("  close_spread: {}", quote(&format_ms(ms)))),
        Some(Spread::Never) => lines.push("  close_spread: never".to_string()),
        None => {}
    }
    if lines.is_empty() {
        return;
    }
    let _ = writeln!(out, "run:");
    for l in lines {
        let _ = writeln!(out, "{l}");
    }
}
