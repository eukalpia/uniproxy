//! `show events [-0hnrswu]* [<ring>]`: the lines a `ring` section keeps, as HAProxy's event sinks.
//!
//! The reply is one block of text, so `-w` (wait for new lines) cannot be given: it is refused
//! with its reason. `-n` gives nothing but what is new, and with no `-w` that is nothing.

use crate::backend::{Backend, EventRing};
use crate::command::EventsOptions;
use crate::exec::Response;
use crate::level::Level;

/// Most lines one dump gives. A ring may hold a gigabyte; one reply must not.
pub const MAX_EVENT_LINES: usize = 100_000;

const WAIT_REFUSED: &str = "show events -w is not supported: a reply of this endpoint is one block of text, so it cannot follow new events. Dump with -n and ask again, or read the ring from a server of its own (server lines of the ring section).\n";

/// Dumping a ring needs operator level, as in HAProxy; the list needs only user level.
pub fn run(opts: &EventsOptions, level: Level, backend: &dyn Backend) -> Response {
    if opts.help {
        return Response::ok(usage());
    }
    let Some(name) = &opts.ring else {
        return Response::ok(list(&backend.event_rings()));
    };
    if level < Level::Operator {
        return Response::err("Permission denied\n");
    }
    if opts.wait {
        return Response::err(WAIT_REFUSED);
    }
    let Some(lines) = backend.event_lines(name) else {
        return Response::err("No such event sink\n");
    };
    if opts.seek_new {
        return Response::ok("");
    }
    let end = if opts.nul { 0u8 } else { b'\n' };
    let mut out = Vec::new();
    for line in lines.iter().take(MAX_EVENT_LINES) {
        if opts.sanitize {
            out.extend(line.iter().map(|&b| sanitize(b)));
        } else {
            out.extend_from_slice(line);
        }
        out.push(end);
    }
    Response::ok(String::from_utf8_lossy(&out).into_owned())
}

/// `-s`: spaces and tabs become spaces, other control characters and non-ASCII bytes a `?`.
fn sanitize(b: u8) -> u8 {
    match b {
        b' ' => b' ',
        b'\t' => b' ',
        0..=0x1f | 0x7f..=0xff => b'?',
        _ => b,
    }
}

fn list(rings: &[EventRing]) -> String {
    let mut out = String::from("Supported events sinks are listed below. Add combinations of -0(zero), -w(wait), -u(ninterruptible), -n(new), -r(raw), -s(anitize). Any key to stop.\n");
    for r in rings {
        out.push_str(&format!("    {:<10} : type=buffer, {} dropped, {}\n", r.name, r.dropped, r.description));
    }
    out
}

fn usage() -> String {
    "show events [-0hnrswu]* [<sink>]\n\
     -0  delimit the events with a NUL character instead of a line feed.\n\
     -h  show this help.\n\
     -n  seek to the end of the buffer: with -w, only the events that come later.\n\
     -r  raw output (the default).\n\
     -s  sanitize the output: control and non-ASCII characters become '?'.\n\
     -w  not supported here: the reply is one block of text.\n\
     -u  not supported here.\n"
        .to_string()
}

/// `show events` options from the words after the keyword.
pub fn parse(words: &[&str]) -> Result<EventsOptions, String> {
    let mut opts = EventsOptions::default();
    for word in words {
        let Some(flags) = word.strip_prefix('-') else {
            if opts.ring.is_some() {
                return Err("only one sink name may be specified.\n".into());
            }
            opts.ring = Some((*word).to_string());
            continue;
        };
        for c in flags.chars() {
            match c {
                '0' => opts.nul = true,
                'n' => opts.seek_new = true,
                'w' | 'u' => opts.wait = true,
                's' => opts.sanitize = true,
                'r' => opts.sanitize = false,
                'h' => opts.help = true,
                _ => return Err("unknown option\n".into()),
            }
        }
    }
    Ok(opts)
}
