//! YAML emission for top-level `spoe:` engines and `spoe: [...]` attachments.

use std::fmt::Write;

use uniproxy_config::model::{RuleText, SpoeEngine, SpoeTimeouts};

use super::{addr, quote};
use crate::time::format_ms;

/// Emits `spoe: ["eng1", ...]` at `ind` when `list` is non-empty.
pub(super) fn attach_list(out: &mut String, ind: &str, list: &[RuleText]) {
    if list.is_empty() {
        return;
    }
    let items: Vec<String> = list.iter().map(|r| quote(&r.text)).collect();
    let _ = writeln!(out, "{ind}spoe: [{}]", items.join(", "));
}

/// Emits the top-level `spoe:` section.
pub(super) fn engines(out: &mut String, list: &[SpoeEngine]) {
    if list.is_empty() {
        return;
    }
    let _ = writeln!(out, "spoe:");
    for eng in list {
        engine(out, eng);
    }
}

fn engine(out: &mut String, e: &SpoeEngine) {
    let _ = writeln!(out, "  {}:", quote(&e.name));
    let servers: Vec<String> = e.to.iter().map(|a| quote(&addr(a))).collect();
    let _ = writeln!(out, "    to: [{}]", servers.join(", "));

    let def_t = SpoeTimeouts::default();
    if e.timeouts != def_t {
        let mut parts = Vec::new();
        if e.timeouts.hello != def_t.hello {
            parts.push(format!("hello: {}", quote(&format_ms(e.timeouts.hello.as_millis() as u64))));
        }
        if e.timeouts.idle != def_t.idle {
            parts.push(format!("idle: {}", quote(&format_ms(e.timeouts.idle.as_millis() as u64))));
        }
        if e.timeouts.processing != def_t.processing {
            parts.push(format!(
                "processing: {}",
                quote(&format_ms(e.timeouts.processing.as_millis() as u64))
            ));
        }
        let _ = writeln!(out, "    timeouts: {{{}}}", parts.join(", "));
    }

    if e.max_frame_size != SpoeEngine::DEFAULT_MAX_FRAME_SIZE {
        let _ = writeln!(out, "    max_frame_size: {}", e.max_frame_size);
    }
    if e.max_waiting_frames != SpoeEngine::DEFAULT_MAX_WAITING_FRAMES {
        let _ = writeln!(out, "    max_waiting_frames: {}", e.max_waiting_frames);
    }
    if !e.pipelining {
        let _ = writeln!(out, "    pipelining: false");
    }
    if e.continue_on_error {
        let _ = writeln!(out, "    continue_on_error: true");
    }
    if e.force_set_var {
        let _ = writeln!(out, "    force_set_var: true");
    }
    if let Some(v) = &e.set_on_error {
        let _ = writeln!(out, "    set_on_error: {}", quote(v));
    }
    if let Some(v) = &e.set_process_time {
        let _ = writeln!(out, "    set_process_time: {}", quote(v));
    }
    if let Some(v) = &e.set_total_time {
        let _ = writeln!(out, "    set_total_time: {}", quote(v));
    }
    if !e.register_var_names.is_empty() {
        let items: Vec<String> = e.register_var_names.iter().map(|v| quote(v)).collect();
        let _ = writeln!(out, "    register_var_names: [{}]", items.join(", "));
    }
    if e.var_prefix != e.name {
        let _ = writeln!(out, "    var_prefix: {}", quote(&e.var_prefix));
    }
    if let Some(h) = &e.health {
        let _ = writeln!(
            out,
            "    health: {{every: {}, timeout: {}, rise: {}, fall: {}}}",
            quote(&format_ms(h.every.as_millis() as u64)),
            quote(&format_ms(h.timeout.as_millis() as u64)),
            h.rise,
            h.fall
        );
    }
    if e.log.enabled {
        let mut parts = Vec::new();
        if e.log.global {
            parts.push("global: true".to_string());
        }
        if e.log.dontlog_normal {
            parts.push("dontlog_normal: true".to_string());
        }
        if let Some(tag) = &e.log.tag {
            parts.push(format!("tag: {}", quote(tag)));
        }
        if !e.log.targets.is_empty() {
            let items: Vec<String> = e.log.targets.iter().map(|t| quote(&t.text)).collect();
            parts.push(format!("targets: [{}]", items.join(", ")));
        }
        if !e.log.to.is_empty() {
            let items: Vec<String> = e.log.to.iter().map(|t| quote(&t.text)).collect();
            parts.push(format!("to: [{}]", items.join(", ")));
        }
        if parts.is_empty() {
            let _ = writeln!(out, "    log: true");
        } else {
            let _ = writeln!(out, "    log: {{{}}}", parts.join(", "));
        }
    }

    if !e.messages.is_empty() {
        let _ = writeln!(out, "    messages:");
        for m in &e.messages {
            let _ = writeln!(out, "      {}:", quote(&m.name));
            if let Some(ev) = m.event {
                let _ = writeln!(out, "        event: {}", quote(ev.as_str()));
            }
            if let Some(c) = &m.cond {
                let (key, expr) = c.text.split_once(char::is_whitespace).unwrap_or(("if", &c.text));
                let _ = writeln!(out, "        {key}: {}", quote(expr.trim()));
            }
            if !m.acls.is_empty() {
                let _ = writeln!(out, "        acls:");
                // Lines of one name are alternatives, and one key here.
                let mut names: Vec<&str> = Vec::new();
                for a in &m.acls {
                    if !names.contains(&a.name.as_str()) {
                        names.push(&a.name);
                    }
                }
                for name in names {
                    let lines: Vec<String> = m.acls.iter().filter(|a| a.name == name).map(|a| quote(&a.body.text)).collect();
                    let _ = match &lines[..] {
                        [one] => writeln!(out, "          {}: {one}", quote(name)),
                        all => writeln!(out, "          {}: [{}]", quote(name), all.join(", ")),
                    };
                }
            }
            if !m.args.is_empty() {
                let items: Vec<String> = m
                    .args
                    .iter()
                    .map(|a| {
                        if a.name.is_empty() {
                            quote(&a.expr.text)
                        } else {
                            quote(&format!("{}={}", a.name, a.expr.text))
                        }
                    })
                    .collect();
                let _ = writeln!(out, "        args: [{}]", items.join(", "));
            }
        }
    }

    if !e.groups.is_empty() {
        let _ = writeln!(out, "    groups:");
        for g in &e.groups {
            let items: Vec<String> = g.messages.iter().map(|m| quote(m)).collect();
            let _ = writeln!(out, "      {}: [{}]", quote(&g.name), items.join(", "));
        }
    }
}
