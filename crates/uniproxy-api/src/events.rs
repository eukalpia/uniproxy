//! `show events [-0hnrswu]* [<ring>]`: the lines a `ring` section keeps, as HAProxy's event sinks.
//!
//! `-w` waits for new lines: whoever keeps the connection of a command socket does that. An answer over HTTP
//! is one block of text, so there it is refused with its reason. `-n` gives nothing but what is new, and with no
//! `-w` that is nothing.

use crate::backend::{Backend, EventRing};
use crate::command::EventsOptions;
use crate::exec::Response;
use crate::level::Level;

/// Most lines one dump gives. A ring may hold a gigabyte; one reply must not.
pub const MAX_EVENT_LINES: usize = 100_000;

const WAIT_REFUSED: &str = "show events -w is for a command socket (listen.command_sockets): an answer over HTTP is one block of text, so it cannot follow new events.\n";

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
    Response::ok(text(&lines[..lines.len().min(MAX_EVENT_LINES)], opts))
}

/// Lines of a ring as `opts` wants them.
pub fn text(lines: &[Vec<u8>], opts: &EventsOptions) -> String {
    let end = if opts.nul { 0u8 } else { b'\n' };
    let mut out = Vec::new();
    for line in lines {
        if opts.sanitize {
            out.extend(line.iter().map(|&b| sanitize(b)));
        } else {
            out.extend_from_slice(line);
        }
        out.push(end);
    }
    String::from_utf8_lossy(&out).into_owned()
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
     -w  wait for new events, on a command socket only; any key, or the end of the client's side, stops it.\n\
     -u  the same as -w.\n"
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
