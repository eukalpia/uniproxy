//! `tune.h2.*`, `tune.http.maxhdr`, the socket buffers and the limits on rates (`maxconnrate`,
//! `maxcomprate`, ...) of the global section. They become `limits`.
//!
//! These settings trade memory for speed, so one that UniProxy does not go as far with is not an
//! error: the nearest value is taken, with a warning.

use super::Ctx;
use super::logging::GlobalOpts;
use crate::lexer::Word;
use uniproxy_config::model::SpreadConnections;

/// What the section says. `None`: nothing.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Tune {
    /// `tune.h2.max-concurrent-streams` and `tune.h2.initial-window-size`: for a side that has
    /// none of its own, whatever the order of the lines.
    pub streams: Option<u32>,
    pub window: Option<u32>,
    pub h2: Option<bool>,
    /// `h2-workaround-bogus-websocket-clients` takes it away.
    pub websocket: Option<bool>,
    pub max_total_streams: Option<u32>,
    pub max_frame_size: Option<u32>,
    pub header_table_size: Option<u32>,
    pub max_header_fields: Option<u32>,
    pub max_tls_connections: Option<u32>,
    /// `tune.peers.max-updates-at-once`: limits.peers_max_updates.
    pub peers_max_updates: Option<u32>,
    /// `spread-checks` (percent) and `max-spread-checks` (delay): limits.spread_checks and limits.max_spread_checks.
    pub spread_checks: Option<u32>,
    pub max_spread_checks: Option<std::time::Duration>,
    /// `tune.max-checks-per-thread`: limits.max_checks.
    pub max_checks: Option<u32>,
    /// `h1-accept-payload-with-any-method`: limits.http10_payload.
    pub http10_payload: Option<bool>,
    /// `tune.streams-elasticity`: limits.streams_elasticity.
    pub streams_elasticity: Option<u32>,
    /// `tune.comp.maxlevel`: the level of the compression of every site.
    pub compress_level: Option<u32>,
    /// `tune.h2.log-errors`: limits.http2.log_errors.
    pub h2_log_errors: Option<String>,
    /// `tune.glitches.kill.cpu-usage`: limits.glitches_cpu.
    pub glitches_cpu: Option<u32>,
    pub connections_per_second: Option<u32>,
    pub sessions_per_second: Option<u32>,
    pub tls_per_second: Option<u32>,
    /// `maxcomprate`, in kilobytes.
    pub compression_rate: Option<u32>,
    pub compression_cpu: Option<u32>,
    /// `maxzlibmem`, in megabytes.
    pub compression_memory: Option<u32>,
    /// `maxpipes`, and 0 for `nosplice`.
    pub pipes: Option<u32>,
    pub no_pipes: bool,
    /// `tune.listener.multi-queue`: limits.spread_connections.
    pub spread_connections: Option<SpreadConnections>,
    /// `tune.quic.*` of the frontend side.
    pub quic: super::quic::QuicTune,
    /// `tune.vars.*`: the sizes of the variables, in bytes. `None`: not set; 0 is no limit.
    pub vars: VarsTune,
    /// `fe`, `frontend`, `client`
    pub client: Side,
    /// `be`, `backend`, `server`
    pub server: Side,
}

/// `tune.vars.global-max-size` and the others.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VarsTune {
    pub global: Option<u32>,
    pub proc: Option<u32>,
    pub sess: Option<u32>,
    pub txn: Option<u32>,
    pub reqres: Option<u32>,
    pub check: Option<u32>,
    /// `tune.vars.from-map.max`: entries per `set-vars-from-map`.
    pub from_map: Option<u32>,
}

/// The connections of clients, or those to servers.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Side {
    pub streams: Option<u32>,
    pub window: Option<u32>,
    pub glitches: Option<u32>,
    /// What all streams of a connection may receive ahead (`rxbuf`).
    pub connection_window: Option<u32>,
    pub rcvbuf: Option<u32>,
    pub sndbuf: Option<u32>,
    pub notsent_lowat: Option<u32>,
}

/// The values that UniProxy takes.
struct Range {
    min: u32,
    max: u32,
    /// Bytes, which may be written `16k`.
    size: bool,
    /// Zero is "no limit" in HAProxy. Where it is not, it means "not set".
    endless: bool,
}

const fn count(min: u32, max: u32, endless: bool) -> Range {
    Range { min, max, size: false, endless }
}

const fn size(min: u32, max: u32) -> Range {
    Range { min, max, size: true, endless: false }
}

const STREAMS: Range = count(1, 10_000, true);
const TOTAL_STREAMS: Range = count(1, 10_000_000, false);
const GLITCHES: Range = count(1, 100_000, true);
const FIELDS: Range = count(1, 32_767, false);
const WINDOW: Range = size(65_535, 1 << 20);
const FRAME: Range = size(16 << 10, 1 << 20);
const TABLE: Range = size(0, 64 << 10);
const BUFFER: Range = size(4 << 10, 16 << 20);
const LOWAT: Range = size(1, 16 << 20);
const CONNECTIONS: Range = count(1, 10_000_000, false);
// 0 is no limit: the range starts at 0.
const VARS: Range = size(0, u32::MAX);

/// Handles the keywords of this module. `false`: not one of them.
pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    if let Some(why) = not_taken(kw) {
        cx.diags.warn(line, format!("{kw} не переносится: {why}"));
        return true;
    }
    let t = &mut g.tune;
    match kw {
        "tune.streams-elasticity" => match args {
            [n] if n.text.parse::<u32>().is_ok_and(|n| n == 0 || (100..=1_000_000).contains(&n)) => {
                t.streams_elasticity = n.text.parse().ok();
                return true;
            }
            _ => {
                cx.diags.error(line, "tune.streams-elasticity: нужно число процентов, 0 или от 100 до 1000000");
                return true;
            }
        },
        "tune.comp.maxlevel" => match args {
            [n] if n.text.parse::<u32>().is_ok_and(|n| (1..=9).contains(&n)) => {
                t.compress_level = n.text.parse().ok();
                return true;
            }
            _ => {
                cx.diags.error(line, "tune.comp.maxlevel: нужно число от 1 до 9");
                return true;
            }
        },
        // Whatever `maxpipes` says.
        "nosplice" if args.is_empty() => {
            (t.pipes, t.no_pipes) = (Some(0), true);
            return true;
        }
        "maxpipes" if t.no_pipes => return true,
        "tune.listener.multi-queue" => {
            t.spread_connections = match args {
                [w] if w.is("on") => Some(SpreadConnections::Load),
                [w] if w.is("fair") => Some(SpreadConnections::Even),
                [w] if w.is("off") => Some(SpreadConnections::Off),
                _ => {
                    cx.diags.error(line, "tune.listener.multi-queue: ожидалось on, fair или off");
                    None
                }
            };
            return true;
        }
        // HAProxy: a percentage 0..50, and a delay; the first `spread-checks` line is the one that counts.
        "spread-checks" => {
            let [w] = args else {
                cx.diags.error(line, "spread-checks: нужен один процент (0..50)");
                return true;
            };
            match w.text.parse::<u32>() {
                Ok(v) if v <= 50 => t.spread_checks = Some(v),
                _ => cx.diags.error(line, format!("spread-checks: \"{}\" не в диапазоне 0..50", w.text)),
            }
            return true;
        }
        // A hundred of them can be used without a word.
        "tune.stick-counters" => {
            if !matches!(args, [n] if n.text.parse::<u32>().is_ok_and(|n| n <= 100)) {
                cx.diags.error(line, "tune.stick-counters: нужно число от 0 до 100");
            }
            return true;
        }
        "tune.h2.log-errors" => {
            match args.first().map(|w| uniproxy_config::value::parse_h2_errors(&w.text)) {
                Some(Ok(_)) => t.h2_log_errors = args.first().map(|w| w.text.clone()),
                _ => cx.diags.error(line, "tune.h2.log-errors: нужно none, connection или stream"),
            }
            return true;
        }
        "tune.glitches.kill.cpu-usage" => {
            match args {
                [n] if n.text.parse::<u8>().is_ok_and(|n| n <= 100) => t.glitches_cpu = n.text.parse().ok(),
                _ => cx.diags.error(line, "tune.glitches.kill.cpu-usage: нужно число от 0 до 100"),
            }
            return true;
        }
        "tune.max-checks-per-thread" => {
            match args {
                [n] if n.text.parse::<u32>().is_ok_and(|n| n <= 1_000_000) => t.max_checks = n.text.parse().ok(),
                _ => cx.diags.error(line, "tune.max-checks-per-thread: нужно число от 0 до 1000000"),
            }
            return true;
        }
        "max-spread-checks" => {
            let [w] = args else {
                cx.diags.error(line, "max-spread-checks: нужна длительность");
                return true;
            };
            match crate::time::parse_ms(&w.text) {
                Ok(ms) if ms > 0 => t.max_spread_checks = Some(std::time::Duration::from_millis(ms)),
                _ => cx.diags.error(line, format!("max-spread-checks: \"{}\" не длительность больше нуля", w.text)),
            }
            return true;
        }
        _ => {}
    }
    let (slot, range) = match kw {
        "h2-workaround-bogus-websocket-clients" if args.is_empty() => {
            t.websocket = Some(false);
            return true;
        }
        "no" if matches!(args, [w] if w.is("h2-workaround-bogus-websocket-clients")) => {
            t.websocket = None;
            return true;
        }
        "tune.h2.fe.enabled" => {
            match args {
                [w] if w.is("on") => t.h2 = Some(true),
                [w] if w.is("off") => t.h2 = Some(false),
                _ => cx.diags.error(line, format!("{kw}: on или off")),
            }
            return true;
        }
        "tune.h2.max-concurrent-streams" => (&mut t.streams, STREAMS),
        "tune.h2.fe.max-concurrent-streams" => (&mut t.client.streams, STREAMS),
        "tune.h2.be.max-concurrent-streams" => (&mut t.server.streams, STREAMS),
        "tune.h2.initial-window-size" => (&mut t.window, WINDOW),
        "tune.h2.fe.initial-window-size" => (&mut t.client.window, WINDOW),
        "tune.h2.be.initial-window-size" => (&mut t.server.window, WINDOW),
        "tune.h2.fe.glitches-threshold" => (&mut t.client.glitches, GLITCHES),
        "tune.h2.be.glitches-threshold" => (&mut t.server.glitches, GLITCHES),
        "tune.h2.fe.rxbuf" => (&mut t.client.connection_window, size(64 << 10, 4 << 20)),
        "tune.h2.be.rxbuf" => (&mut t.server.connection_window, size(64 << 10, 16 << 20)),
        "tune.h2.fe.max-total-streams" => (&mut t.max_total_streams, TOTAL_STREAMS),
        "tune.h2.max-frame-size" => (&mut t.max_frame_size, FRAME),
        "tune.h2.header-table-size" => (&mut t.header_table_size, TABLE),
        "tune.http.maxhdr" => (&mut t.max_header_fields, FIELDS),
        "tune.vars.global-max-size" => (&mut t.vars.global, VARS),
        "tune.vars.proc-max-size" => (&mut t.vars.proc, VARS),
        "tune.vars.sess-max-size" => (&mut t.vars.sess, VARS),
        "tune.vars.txn-max-size" => (&mut t.vars.txn, VARS),
        "tune.vars.reqres-max-size" => (&mut t.vars.reqres, VARS),
        "tune.vars.check-max-size" => (&mut t.vars.check, VARS),
        "tune.vars.from-map.max" => (&mut t.vars.from_map, count(0, u32::MAX, false)),
        "maxsslconn" => (&mut t.max_tls_connections, CONNECTIONS),
        "tune.peers.max-updates-at-once" => (&mut t.peers_max_updates, count(1, 100_000, false)),
        "maxconnrate" => (&mut t.connections_per_second, CONNECTIONS),
        "maxsessrate" => (&mut t.sessions_per_second, CONNECTIONS),
        "maxsslrate" => (&mut t.tls_per_second, CONNECTIONS),
        "maxcomprate" => (&mut t.compression_rate, CONNECTIONS),
        "maxcompcpuusage" => (&mut t.compression_cpu, count(1, 100, false)),
        "maxpipes" => (&mut t.pipes, count(0, 1_000_000, false)),
        "maxzlibmem" => (&mut t.compression_memory, count(1, 1 << 20, false)),
        "tune.rcvbuf.frontend" | "tune.rcvbuf.client" => (&mut t.client.rcvbuf, BUFFER),
        "tune.rcvbuf.backend" | "tune.rcvbuf.server" => (&mut t.server.rcvbuf, BUFFER),
        "tune.sndbuf.frontend" | "tune.sndbuf.client" => (&mut t.client.sndbuf, BUFFER),
        "tune.sndbuf.backend" | "tune.sndbuf.server" => (&mut t.server.sndbuf, BUFFER),
        "tune.notsent-lowat.client" => (&mut t.client.notsent_lowat, LOWAT),
        "tune.notsent-lowat.server" => (&mut t.server.notsent_lowat, LOWAT),
        _ => return false,
    };
    match args {
        [w] => match number(&w.text, range.size) {
            Some(n) => *slot = within(n, &range, kw, line, cx),
            None if range.size => cx.diags.error(line, format!("{kw}: \"{}\" — не размер (65536, 64k, 1m)", w.text)),
            None => cx.diags.error(line, format!("{kw}: \"{}\" — не число", w.text)),
        },
        _ => cx.diags.error(line, format!("{kw} принимает одно значение")),
    }
    true
}

/// Why a keyword has no counterpart.
fn not_taken(kw: &str) -> Option<&'static str> {
    Some(match kw {
        "tune.h2.fe.max-rst-at-once" => "соединение, которое сбрасывает потоки слишком часто, UniProxy закрывает (limits.http2.max_resets_per_second)",
        "tune.h2.fe.max-frames-at-once" | "tune.h2.be.max-frames-at-once" => "очерёдность соединений задаёт планировщик UniProxy",
        "tune.http.cookielen" => "длину захвата задаёт сам захват (captures, len)",
        "tune.http.logurilen" => "адрес запроса в журнале не обрезается, его длину ограничивает limits.max_header",
        "tune.maxaccept" => "сколько соединений принять за один проход, решает планировщик UniProxy",
        "tune.maxrewrite" | "tune.bufsize.small" | "tune.bufsize.large" => "размеры буферов UniProxy выбирает сам, резерва под переписывание нет",
        _ => return None,
    })
}

/// `65536`; a size also as `64k`, `1M`, `1g`.
pub(super) fn number(text: &str, size: bool) -> Option<u64> {
    let digits = text.trim_end_matches(|c: char| !c.is_ascii_digit());
    let unit = match &text[digits.len()..] {
        "" => 1,
        "k" | "K" if size => 1 << 10,
        "m" | "M" if size => 1 << 20,
        "g" | "G" if size => 1 << 30,
        _ => return None,
    };
    let plain = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    digits.parse::<u64>().ok().filter(|_| plain)?.checked_mul(unit)
}

/// `n`, or the nearest value that UniProxy takes.
fn within(n: u64, range: &Range, kw: &str, line: usize, cx: &mut Ctx<'_>) -> Option<u32> {
    if n == 0 && range.min > 0 {
        if range.endless {
            cx.diags.warn(line, format!("{kw} 0: в UniProxy этот предел есть всегда, остаётся обычный"));
        }
        return None;
    }
    let near = u32::try_from(n).unwrap_or(u32::MAX).clamp(range.min, range.max);
    if u64::from(near) != n {
        cx.diags.warn(line, format!("{kw}: UniProxy принимает от {} до {}, взято {near}", range.min, range.max));
    }
    Some(near)
}

#[cfg(test)]
mod tests {
    use super::number;

    #[test]
    fn sizes_are_written_as_in_haproxy() {
        for (text, n) in [("0", 0), ("65536", 65_536), ("64k", 65_536), ("2M", 2 << 20), ("1g", 1 << 30)] {
            assert_eq!(number(text, true), Some(n), "{text}");
        }
        for text in ["", "k", "1kb", "-1", "+1", "1 k", "1.5k", "0x10", "99999999999999999999", "99999999999g"] {
            assert_eq!(number(text, true), None, "{text}");
        }
        assert_eq!(number("16k", false), None);
        assert_eq!(number("16", false), Some(16));
    }
}
