//! HTTP/3 in haproxy.cfg: `bind quic4@ADDR ...` (also `quic6@`, `quic+ipv4@`, `quic+ipv6@`), the
//! QUIC keywords of such a bind, and the `tune.quic.*` settings of the global section. They become
//! `listen.http3` and `limits.http3` (the listener itself is in routes/http3.rs).
//!
//! A setting that only tunes the QUIC algorithm and has no counterpart is a warning, named in
//! `NOT_TAKEN`. The names of older versions are taken too. A value outside UniProxy's bounds is taken as the nearest one, with a warning.

use std::time::Duration;

use super::Ctx;
use super::bind::{self, CertSource};
use super::logging::GlobalOpts;
use super::place::{self, UnixBind};
use super::tune::number;
use super::Proxy;
use crate::lexer::Word;
use uniproxy_config::model::{Address, Congestion, ListenOptions};

/// The `tune.quic.*` settings that UniProxy takes, with their values already within its bounds.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct QuicTune {
    /// `tune.quic.listen off`: no HTTP/3 listener at all.
    pub listen: Option<bool>,
    /// `tune.quic.fe.max-idle-timeout`.
    pub idle_timeout: Option<Duration>,
    /// `tune.quic.fe.stream.max-concurrent`.
    pub max_streams: Option<u32>,
    /// `tune.quic.fe.stream.rxbuf`: what all streams of a connection may receive ahead.
    /// `tune.quic.sec.stateless-reset-rate`
    pub stateless_resets: Option<u32>,
    pub connection_window: Option<u32>,
    /// `tune.quic.fe.stream.data-ratio`
    pub stream_part: Option<u32>,
    /// `tune.quic.fe.cc.max-win-size`: the window of a connection.
    pub send_window: Option<u32>,
    /// `tune.quic.fe.sec.retry-threshold`.
    pub retry_from_total: Option<u32>,
    /// `tune.quic.mem.tx-max`.
    pub send_memory: Option<u64>,
    /// `tune.quic.fe.stream.max-total`.
    pub max_total_streams: Option<u32>,
    /// `tune.quic.fe.sec.glitches-threshold`.
    pub glitches: Option<u32>,
    /// `tune.quic.fe.tx.udp-gso`.
    pub segmentation: Option<bool>,
}

/// What the QUIC keywords of one `bind` line say.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct QuicKeys {
    /// `quic-cc-algo`: the algorithm. `None` for `nocc` and when the line says nothing.
    pub congestion: Option<Congestion>,
    /// `quic-cc-algo ALGO(WINDOW)`.
    pub window: Option<u32>,
    /// `quic-force-retry`.
    pub force_retry: bool,
}

/// A `bind quic4@...` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicBind {
    pub addr: Address,
    pub line: usize,
    pub certs: Vec<CertSource>,
    /// Explicit `strict-sni` / `no-strict-sni` on the QUIC bind, checked against the HTTPS bind.
    pub strict_sni: Option<bool>,
    /// The network options only: interface, v4v6, v6only and transparent.
    pub net: ListenOptions,
    /// `allow-0rtt`.
    pub early_data: bool,
    pub keys: QuicKeys,
}

/// `limits.http3` as the importer writes it. `None`: the file says nothing about it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Http3Limits {
    pub max_streams: Option<u32>,
    pub max_total_streams: Option<u32>,
    pub glitches: Option<u32>,
    /// `tune.quic.sec.stateless-reset-rate`
    pub stateless_resets: Option<u32>,
    pub connection_window: Option<u32>,
    /// `tune.quic.fe.stream.data-ratio`: the part of it that one stream may have, in percent.
    pub stream_part: Option<u32>,
    pub send_window: Option<u32>,
    pub idle_timeout: Option<Duration>,
    pub congestion: Option<Congestion>,
    pub retry_from: Option<u32>,
    pub retry_from_total: Option<u32>,
    pub send_memory: Option<u64>,
    pub segmentation: Option<bool>,
}

impl Http3Limits {
    /// `limits.http3.stream_window`, if a part is given: at least as much as one buffer.
    pub fn stream_window(&self) -> Option<u32> {
        const USUAL: u32 = 1 << 20;
        let whole = u64::from(self.connection_window.unwrap_or(USUAL));
        Some((whole * u64::from(self.stream_part?) / 100).clamp(64 << 10, 4 << 20) as u32)
    }
}

/// The `tune.quic.*` keywords that have no counterpart, with why.
const NOT_TAKEN: &[(&str, &str)] = &[
    ("fe.cc.cubic-min-losses", "порог потерь для Cubic задаёт алгоритм UniProxy"),
    ("fe.cc.hystart", "HyStart++ UniProxy не переключает"),
    ("fe.cc.max-frame-loss", "предел потерянных кадров UniProxy не задаёт"),
    ("fe.cc.reorder-ratio", "порог переупорядочивания пакетов UniProxy задаёт сам"),
    ("fe.tx.pacing", "темп отправки UniProxy задаёт сам"),
    ("frontend.conn-tx-buffers.limit", "предел в буферах на соединение UniProxy задаёт в байтах (limits.http3.send_window)"),
    ("interop", "тестов совместимости QUIC в UniProxy нет"),
    ("zero-copy-fwd-send", "копирование при передаче UniProxy выбирает сам"),
];

/// The names that HAProxy 2.6 to 3.2 had for these settings, without `tune.quic.`, and those of now.
const OLD_NAMES: &[(&str, &str)] = &[
    ("cc-hystart", "fe.cc.hystart"),
    ("cc.cubic.min-losses", "fe.cc.cubic-min-losses"),
    ("disable-tx-pacing", "fe.tx.pacing"),
    ("frontend.default-max-window-size", "fe.cc.max-win-size"),
    ("frontend.glitches-threshold", "fe.sec.glitches-threshold"),
    ("frontend.max-data-size", "fe.stream.rxbuf"),
    ("frontend.max-idle-timeout", "fe.max-idle-timeout"),
    ("frontend.max-streams-bidi", "fe.stream.max-concurrent"),
    ("frontend.max-tx-mem", "mem.tx-max"),
    ("frontend.stream-data-ratio", "fe.stream.data-ratio"),
    ("max-frame-loss", "fe.cc.max-frame-loss"),
    ("reorder-ratio", "fe.cc.reorder-ratio"),
    ("retry-threshold", "fe.sec.retry-threshold"),
    ("socket-owner", "fe.sock-per-conn"),
];

/// Whether the address of a `bind` line is QUIC.
pub(super) fn is_quic(text: &str) -> bool {
    matches!(text.split_once('@'), Some(("quic4" | "quic6" | "quic+ipv4" | "quic+ipv6", _)))
}

/// The address of a QUIC bind: the UDP socket is that of `ipv4@` or `ipv6@` with the same text.
fn address(text: &str, unix: &UnixBind) -> Result<Address, String> {
    let (family, rest) = text.split_once('@').ok_or_else(|| "нет семейства".to_string())?;
    let plain = if family.ends_with('4') { "ipv4" } else { "ipv6" };
    place::of_bind(&format!("{plain}@{rest}"), unix)
}

/// `bind quic4@ADDR ssl crt ...`: the HTTP/3 listener that the frontend asks for.
pub(super) fn bind(p: &mut Proxy, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(first) = args.first() else { return };
    let addr = match address(&first.text, &cx.unix_bind) {
        Ok(addr) => addr,
        Err(why) => {
            cx.diags.error(line, format!("bind: адрес \"{}\" не поддерживается: {why}", first.text));
            return;
        }
    };
    let Some(opts) = bind::bind_options(args, line, cx, true) else { return };
    let bind::BindOpts { certs, accept_proxy, extra, quic: keys, .. } = opts;
    if certs.is_empty() {
        cx.diags.error(line, "bind quic: нужен crt, HTTP/3 идёт только по TLS: bind quic4@:443 ssl crt ...");
        return;
    }
    if accept_proxy {
        cx.diags.error(line, "bind quic: accept-proxy не переносится: PROXY-заголовок приходит по TCP, а HTTP/3 идёт по UDP");
        return;
    }
    if extra.verify.is_some()
        || extra.ca_file.is_some()
        || extra.crl_file.is_some()
        || extra.ca_verify.is_some()
        || extra.no_ca_names.is_some()
        || extra.ignored.is_some()
    {
        cx.diags.error(
            line,
            "bind quic: проверка клиентских сертификатов (verify, ca-file, crl-file, ca-verify-file, no-ca-names, crt-ignore-err, ca-ignore-err) на HTTP/3 не переносится: UniProxy не запрашивает клиентские сертификаты по QUIC и отвечает 421 на сайтах с client_auth",
        );
        return;
    }
    if extra.no_alpn {
        cx.diags.error(line, "bind quic: no-alpn не переносится: на QUIC UniProxy говорит только h3");
        return;
    }
    if let Some(name) = extra.alpn.iter().find(|name| name.as_str() != "h3") {
        cx.diags.error(line, format!("bind quic: alpn \"{name}\" не переносится: на QUIC UniProxy говорит только h3"));
        return;
    }
    let strict_sni = extra.strict_sni.map(|(on, _)| on);
    if extra.versions.is_set()
        || extra.lists.is_set()
        || extra.client_ciphers
        || extra.tickets.is_some()
        || extra.ticket_keys.is_some()
    {
        cx.diags.warn(line, "bind quic: параметры TLS (версии, шифры, кривые, tickets) не переносятся: HTTP/3 берёт настройки tls");
    }
    let tcp_only = ListenOptions { interface: None, v4v6: false, v6only: false, transparent: false, ..extra.sock.clone() };
    if tcp_only != ListenOptions::default() {
        cx.diags.warn(line, "bind quic: параметры TCP-сокета (backlog, tfo, user, mode и другие) на UDP не действуют и опущены");
    }
    let (net, early_data) = (network(&extra.sock), extra.early_data.is_some());
    p.quic.push(QuicBind { addr, line, certs, strict_sni, net, early_data, keys });
}

/// The QUIC keywords of a bind line. `false`: the line is an error, and that is said.
pub(super) fn option(keys: &mut QuicKeys, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    match opt {
        "quic-force-retry" => keys.force_retry = true,
        "quic-cc-algo" => {
            let Some(w) = args.get(*i) else {
                cx.diags.error(line, "bind quic-cc-algo без значения");
                return false;
            };
            *i += 1;
            let (algo, window) = match parse_cc(&w.text) {
                Ok(parts) => parts,
                Err(why) => {
                    cx.diags.error(line, format!("bind quic-cc-algo: {why}"));
                    return false;
                }
            };
            keys.congestion = match algo {
                "cubic" => Some(Congestion::Cubic),
                "newreno" => Some(Congestion::NewReno),
                "bbr" => Some(Congestion::Bbr),
                _ => {
                    cx.diags.warn(line, "quic-cc-algo nocc не переносится: отладочный режим без управления перегрузкой, берётся cubic");
                    None
                }
            };
            keys.window = window.map(|n| take(n, 64 << 10, 16 << 20, "quic-cc-algo: окно", line, cx) as u32);
        }
        _ => {
            // quic-socket: the socket of a connection is the one of the thread, which UniProxy picks.
            if matches!(args.get(*i), Some(w) if w.is("connection") || w.is("listener")) {
                *i += 1;
            }
            cx.diags.warn(line, "quic-socket не переносится: UniProxy сам выбирает сокет соединения, у потока свой");
        }
    }
    true
}

/// `cubic(1m)`, `bbr`, `nocc`: the algorithm, and the window in the parentheses if there is one.
fn parse_cc(text: &str) -> Result<(&str, Option<u64>), String> {
    let (algo, inside) = match text.split_once('(') {
        Some((algo, rest)) => (algo, Some(rest.strip_suffix(')').ok_or_else(|| format!("\"{text}\": нет закрывающей скобки"))?)),
        None => (text, None),
    };
    if !matches!(algo, "cubic" | "newreno" | "bbr" | "nocc") {
        return Err(format!("\"{algo}\": ожидалось cubic, newreno, bbr или nocc"));
    }
    let first = inside.and_then(|s| s.split(',').next()).filter(|w| !w.is_empty());
    let window = match first {
        Some(w) => Some(number(w, true).ok_or_else(|| format!("окно \"{w}\": не размер (1m, 64k)"))?),
        None => None,
    };
    Ok((algo, window))
}

/// `tune.quic.*` of the global section. `false`: not one of them.
pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    // Needed only where OpenSSL has no QUIC; rustls has it.
    if kw == "limited-quic" {
        return true;
    }
    // The settings of older versions that are a word alone.
    match kw {
        "no-quic" => {
            g.tune.quic.listen = Some(false);
            return true;
        }
        "tune.quic.disable-udp-gso" => {
            g.tune.quic.segmentation = Some(false);
            return true;
        }
        _ => {}
    }
    let Some(key) = kw.strip_prefix("tune.quic.") else { return false };
    let key = OLD_NAMES.iter().find(|(old, _)| *old == key).map_or(key, |(_, now)| now);
    if key.starts_with("be.") {
        cx.diags.warn(line, format!("{kw} не переносится: это QUIC к серверам, а UniProxy к серверам по QUIC не ходит"));
        return true;
    }
    if let Some((_, why)) = NOT_TAKEN.iter().find(|(k, _)| *k == key) {
        cx.diags.warn(line, format!("{kw} не переносится: {why}"));
        return true;
    }
    if key == "fe.sock-per-conn" {
        cx.diags.warn(line, format!("{kw} не переносится: сокет соединения выбирает UniProxy, у потока свой"));
        return true;
    }
    let known = [
        "listen",
        "fe.max-idle-timeout",
        "fe.stream.max-concurrent",
        "fe.stream.max-total",
        "fe.stream.rxbuf",
        "fe.stream.data-ratio",
        "fe.sec.retry-threshold",
        "sec.stateless-reset-rate",
        "fe.sec.glitches-threshold",
        "fe.tx.udp-gso",
        "fe.cc.max-win-size",
        "mem.tx-max",
    ];
    if !known.contains(&key) {
        return false;
    }
    let [value] = args else {
        cx.diags.error(line, format!("{kw} принимает одно значение"));
        return true;
    };
    let text = value.text.as_str();
    let q = &mut g.tune.quic;
    match key {
        "listen" => match text {
            "on" => q.listen = Some(true),
            "off" => q.listen = Some(false),
            _ => cx.diags.error(line, format!("{kw}: ожидалось on или off, а не \"{text}\"")),
        },
        "fe.tx.udp-gso" => match text {
            "on" => q.segmentation = Some(true),
            "off" => q.segmentation = Some(false),
            _ => cx.diags.error(line, format!("{kw}: ожидалось on или off, а не \"{text}\"")),
        },
        "fe.max-idle-timeout" => {
            let ms = if text == "0" {
                cx.diags.warn(line, format!("{kw} 0: HAProxy отключает тайм-аут, UniProxy его не отключает: взято самое большое, 10m"));
                600_000
            } else {
                match crate::time::parse_ms(text) {
                    Ok(ms) => ms,
                    Err(why) => return fail(cx, line, kw, &why),
                }
            };
            q.idle_timeout = Some(Duration::from_millis(take(ms, 1000, 600_000, kw, line, cx)));
        }
        "fe.stream.max-concurrent" => {
            let Some(n) = count(text, kw, line, cx) else { return true };
            q.max_streams = Some(take(n, 1, 10_000, kw, line, cx) as u32);
        }
        // Zero is no limit, which is our default.
        "fe.stream.max-total" => match number(text, false) {
            Some(0) => q.max_total_streams = None,
            Some(n) => q.max_total_streams = Some(take(n, 1, 10_000_000, kw, line, cx) as u32),
            None => return fail(cx, line, kw, &format!("\"{text}\" — не число")),
        },
        "fe.sec.glitches-threshold" => match number(text, false) {
            Some(0) => cx.diags.warn(line, format!("{kw} 0: в UniProxy предел нарушений есть всегда, остаётся обычный (limits.http3.glitches_threshold)")),
            Some(n) => q.glitches = Some(take(n, 1, 100_000, kw, line, cx) as u32),
            None => return fail(cx, line, kw, &format!("\"{text}\" — не число")),
        },
        "fe.sec.retry-threshold" => {
            let Some(n) = count(text, kw, line, cx) else { return true };
            q.retry_from_total = Some(take(n, 0, 1_000_000, kw, line, cx) as u32);
        }
        // Zero is no limit there, and that is our default.
        "mem.tx-max" => match number(text, true) {
            Some(0) => q.send_memory = None,
            Some(n) => q.send_memory = Some(take(n, 1 << 20, u64::MAX, kw, line, cx)),
            None => return fail(cx, line, kw, &format!("\"{text}\" — не размер (100m, 2g)")),
        },
        "fe.stream.rxbuf" => match number(text, true) {
            Some(0) => cx.diags.warn(line, format!("{kw} 0: HAProxy берёт размер сам (число потоков на размер буфера), UniProxy берёт свой предел")),
            Some(n) => q.connection_window = Some(take(n, 64 << 10, 16 << 20, kw, line, cx) as u32),
            None => cx.diags.error(line, format!("{kw}: \"{text}\" — не размер (1m, 64k)")),
        },
        "sec.stateless-reset-rate" => {
            let Some(n) = count(text, kw, line, cx) else { return true };
            q.stateless_resets = Some(take(n, 1, 1_000_000, kw, line, cx) as u32);
        }
        "fe.stream.data-ratio" => match text.parse::<u32>() {
            Ok(n) if n <= 100 => q.stream_part = Some(n),
            _ => cx.diags.error(line, format!("{kw}: нужно число от 0 до 100")),
        },
        "fe.cc.max-win-size" => {
            let Some(n) = size(text, kw, line, cx) else { return true };
            q.send_window = Some(take(n, 64 << 10, 16 << 20, kw, line, cx) as u32);
        }
        _ => {}
    }
    true
}

fn fail(cx: &mut Ctx<'_>, line: usize, kw: &str, why: &str) -> bool {
    cx.diags.error(line, format!("{kw}: {why}"));
    true
}

/// A count that HAProxy takes from 1 up; 0 is refused there too.
fn count(text: &str, kw: &str, line: usize, cx: &mut Ctx<'_>) -> Option<u64> {
    let Some(n) = number(text, false) else {
        cx.diags.error(line, format!("{kw}: \"{text}\" — не число"));
        return None;
    };
    if n == 0 {
        cx.diags.error(line, format!("{kw}: HAProxy принимает число от 1"));
        return None;
    }
    Some(n)
}

fn size(text: &str, kw: &str, line: usize, cx: &mut Ctx<'_>) -> Option<u64> {
    let Some(n) = number(text, true) else {
        cx.diags.error(line, format!("{kw}: \"{text}\" — не размер (1m, 64k)"));
        return None;
    };
    if n == 0 {
        cx.diags.error(line, format!("{kw}: HAProxy принимает размер больше 0"));
        return None;
    }
    Some(n)
}

/// `n`, or the nearest value in `lo..=hi`, with a warning when it is not `n`.
fn take(n: u64, lo: u64, hi: u64, what: &str, line: usize, cx: &mut Ctx<'_>) -> u64 {
    let near = n.clamp(lo, hi);
    if near != n {
        cx.diags.warn(line, format!("{what}: UniProxy принимает от {lo} до {hi}, взято {near}"));
    }
    near
}

/// The options that a QUIC listener has of the network: what `listen.http3` takes from a bind.
fn network(o: &ListenOptions) -> ListenOptions {
    ListenOptions { interface: o.interface.clone(), v4v6: o.v4v6, v6only: o.v6only, transparent: o.transparent, ..ListenOptions::default() }
}

/// `limits.http3` of the global settings and of the bind lines (which must agree).
pub(crate) fn limits(q: &QuicTune, keys: &QuicKeys) -> Http3Limits {
    Http3Limits {
        stream_part: q.stream_part,
        stateless_resets: q.stateless_resets,
        max_streams: q.max_streams,
        max_total_streams: q.max_total_streams,
        glitches: q.glitches,
        connection_window: q.connection_window,
        send_window: keys.window.or(q.send_window),
        idle_timeout: q.idle_timeout,
        congestion: keys.congestion,
        retry_from: keys.force_retry.then_some(0),
        retry_from_total: q.retry_from_total,
        send_memory: q.send_memory,
        segmentation: q.segmentation,
    }
}
