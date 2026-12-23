//! `bind` parameters that go to the listener socket, to client certificate checks (verify,
//! ca-file) and to the TLS settings of the listener (versions, session tickets).
use super::{Ctx};
use crate::lexer::Word;
use crate::time;
use std::time::Duration;
use uniproxy_config::model::{Address, ListenOptions, TlsVersion};
use uniproxy_config::value;

#[derive(Debug, Clone, Default)]
pub struct BindExtra {
    pub sock: ListenOptions,
    pub verify: Option<(bool, usize)>,
    pub ca_file: Option<(String, usize)>,
    pub ssl_min: Option<(TlsVersion, usize)>,
    pub ssl_max: Option<(TlsVersion, usize)>,
    /// `no-tlsv12` and `no-tlsv13`: the versions this bind turns off.
    pub no_versions: Vec<(TlsVersion, usize)>,
    /// `tls-tickets` (true) or `no-tls-tickets` (false).
    pub tickets: Option<(bool, usize)>,
    /// `alpn`: only TCP listeners have a choice of protocols.
    pub alpn: Vec<String>,
    /// `strict-sni` (true) or `no-strict-sni` (false).
    pub strict_sni: Option<(bool, usize)>,
    /// `crl-file`: the CRL that checks client certificates against `ca-file`.
    pub crl_file: Option<(String, usize)>,
}

impl BindExtra {
    /// The options that a socket at `addr` has: HAProxy ignores the others.
    pub(super) fn for_socket(&self, addr: &Address, line: usize, cx: &mut Ctx<'_>) -> BindExtra {
        let all = &self.sock;
        let mut ours = match addr {
            Address::Unix(a) => {
                let mut ours = ListenOptions { backlog: all.backlog, ..ListenOptions::default() };
                if a.path().is_some() {
                    (ours.mode, ours.user, ours.group) = (all.mode, all.user.clone(), all.group.clone());
                }
                ours
            }
            _ => ListenOptions { mode: None, user: None, group: None, ..all.clone() },
        };
        if ours != *all {
            cx.diags.warn(line, format!("bind {addr}: параметры другого вида сокетов опущены, HAProxy их не применяет"));
        }
        if matches!(addr, Address::Unix(a) if a.path().is_some()) {
            cx.unix_bind.complete(&mut ours);
        }
        BindExtra { sock: ours, ..self.clone() }
    }
}

/// The TLS settings of a listener. UniProxy has one listener per port, so all TLS binds of it agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenTls {
    pub min: TlsVersion,
    pub max: TlsVersion,
    /// Stateless session tickets (`tls.tickets`).
    pub tickets: bool,
}

impl ListenTls {
    /// What a bind without TLS settings gets: TLS 1.2 to 1.3 and tickets.
    pub const DEFAULT: ListenTls = ListenTls { min: TlsVersion::Tls12, max: TlsVersion::Tls13, tickets: true };
}

/// The TLS settings of a bind, or `None` when it sets none of them. Its versions are those of
/// `ssl-min-ver`..`ssl-max-ver` (TLS 1.2 and 1.3 by default) without the ones it turns off; no
/// version left is an error.
pub fn listen_tls(b: &BindExtra) -> Option<Result<ListenTls, String>> {
    if b.ssl_min.is_none() && b.ssl_max.is_none() && b.no_versions.is_empty() && b.tickets.is_none() {
        return None;
    }
    let min = b.ssl_min.map_or(TlsVersion::Tls12, |(v, _)| v);
    let max = b.ssl_max.map_or(TlsVersion::Tls13, |(v, _)| v);
    let number = |v: TlsVersion| match v {
        TlsVersion::Tls12 => 12,
        TlsVersion::Tls13 => 13,
    };
    let allowed = |v: TlsVersion| {
        let off = b.no_versions.iter().any(|(d, _)| *d == v);
        number(v) >= number(min) && number(v) <= number(max) && !off
    };
    let (v12, v13) = (allowed(TlsVersion::Tls12), allowed(TlsVersion::Tls13));
    let (lowest, highest) = match (v12, v13) {
        (true, true) => (TlsVersion::Tls12, TlsVersion::Tls13),
        (true, false) => (TlsVersion::Tls12, TlsVersion::Tls12),
        (false, true) => (TlsVersion::Tls13, TlsVersion::Tls13),
        (false, false) => return Some(Err("ssl-min-ver, ssl-max-ver, no-tlsv12 и no-tlsv13 не оставляют ни одной версии TLS".into())),
    };
    Some(Ok(ListenTls { min: lowest, max: highest, tickets: b.tickets.is_none_or(|(t, _)| t) }))
}

pub(super) fn option(b: &mut BindExtra, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    match opt {
        "backlog" => {
            let v = value(args, i, opt, line, cx);
            if let Some(v) = v.and_then(|v| bounded(v, 1, 65535, opt, line, cx)) {
                b.sock.backlog = Some(v);
            }
        }
        "mss" => {
            let v = value(args, i, opt, line, cx);
            if let Some(v) = v.and_then(|v| bounded(v, 88, 65535, opt, line, cx)) {
                b.sock.mss = Some(v);
            }
        }
        "interface" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.sock.interface = Some(v.text.clone());
            }
        }
        "tcp-ut" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                match time::parse_ms(&v.text) {
                    Ok(ms) => b.sock.tcp_user_timeout = Some(Duration::from_millis(ms)),
                    Err(e) => cx.diags.error(line, format!("bind tcp-ut: {e}")),
                }
            }
        }
        "defer-accept" => b.sock.defer_accept = true,
        "tfo" => b.sock.tfo = true,
        "v4v6" => b.sock.v4v6 = true,
        "v6only" => b.sock.v6only = true,
        "transparent" => b.sock.transparent = true,
        "mode" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.sock.mode = checked(value::parse_mode(&v.text), opt, line, cx);
            }
        }
        "user" | "uid" | "group" | "gid" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                let name = checked(value::parse_account(&v.text), opt, line, cx);
                *(if matches!(opt, "user" | "uid") { &mut b.sock.user } else { &mut b.sock.group }) = name;
            }
        }
        "verify" => verify(b, args, i, line, cx),
        "ca-file" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.ca_file = Some((v.text.clone(), line));
            }
        }
        "ssl-min-ver" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.ssl_min = min_version(&v.text, line, cx).map(|m| (m, line));
            }
        }
        "ssl-max-ver" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.ssl_max = max_version(&v.text, line, cx).map(|m| (m, line));
            }
        }
        "no-tlsv12" => b.no_versions.push((TlsVersion::Tls12, line)),
        "no-tlsv13" => b.no_versions.push((TlsVersion::Tls13, line)),
        // Never spoken, so turning them off changes nothing.
        "no-sslv3" | "no-tlsv10" | "no-tlsv11" => {}
        "tls-tickets" => b.tickets = Some((true, line)),
        "no-tls-tickets" => b.tickets = Some((false, line)),
        "alpn" => {
            if let Some(names) = value(args, i, opt, line, cx) {
                b.alpn = names.text.split(',').map(str::to_string).collect();
            }
        }
        "no-alpn" => b.alpn.clear(),
        "crl-file" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.crl_file = Some((v.text.clone(), line));
            }
        }
        "strict-sni" => b.strict_sni = Some((true, line)),
        "no-strict-sni" => b.strict_sni = Some((false, line)),
        "ecdhe" | "npn" => {
            let _ = value(args, i, opt, line, cx);
            let why = if opt == "npn" { "NPN заменён ALPN и не поддерживается" } else { "задайте кривые в curves" };
            cx.diags.error(line, format!("bind: параметр \"{opt}\" не переносится: {why}"));
        }
        _ => return false,
    }
    true
}

fn value(args: &[Word], i: &mut usize, opt: &str, line: usize, cx: &mut Ctx<'_>) -> Option<Word> {
    let w = args.get(*i).cloned();
    *i += 1;
    if w.is_none() {
        cx.diags.error(line, format!("bind: {opt} без значения"));
    }
    w
}

fn checked<T>(r: Result<T, value::ValueError>, opt: &str, line: usize, cx: &mut Ctx<'_>) -> Option<T> {
    r.map_err(|e| cx.diags.error(line, format!("bind {opt}: {}", e.message))).ok()
}

fn bounded(w: Word, lo: u32, hi: u32, opt: &str, line: usize, cx: &mut Ctx<'_>) -> Option<u32> {
    match w.text.parse::<u32>() {
        Ok(v) if (lo..=hi).contains(&v) => Some(v),
        _ => {
            cx.diags.error(line, format!("bind {opt}: ожидалось число от {lo} до {hi}, получено \"{}\"", w.text));
            None
        }
    }
}

fn max_version(v: &str, line: usize, cx: &mut Ctx<'_>) -> Option<TlsVersion> {
    match v {
        "TLSv1.2" => Some(TlsVersion::Tls12),
        "TLSv1.3" => Some(TlsVersion::Tls13),
        "SSLv3" | "TLSv1.0" | "TLSv1.1" => {
            cx.diags.error(line, format!("ssl-max-ver {v}: UniProxy не принимает TLS ниже 1.2"));
            None
        }
        other => {
            cx.diags.error(line, format!("ssl-max-ver \"{other}\" не поддерживается"));
            None
        }
    }
}

fn min_version(v: &str, line: usize, cx: &mut Ctx<'_>) -> Option<TlsVersion> {
    match v {
        "TLSv1.2" => Some(TlsVersion::Tls12),
        "TLSv1.3" => Some(TlsVersion::Tls13),
        "SSLv3" | "TLSv1.0" | "TLSv1.1" => {
            cx.diags.error(line, format!("ssl-min-ver {v}: UniProxy не принимает TLS ниже 1.2"));
            None
        }
        other => {
            cx.diags.error(line, format!("ssl-min-ver \"{other}\" не поддерживается"));
            None
        }
    }
}

fn verify(b: &mut BindExtra, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) {
    let Some(mode) = value(args, i, "verify", line, cx) else {
        return;
    };
    match mode.text.as_str() {
        "none" => {}
        "required" => b.verify = Some((true, line)),
        "optional" => b.verify = Some((false, line)),
        other => cx.diags.error(line, format!("bind verify \"{other}\": ожидалось none, required или optional")),
    }
}

pub(super) fn finish(b: &BindExtra, line: usize, cx: &mut Ctx<'_>) -> bool {
    match (&b.verify, &b.ca_file) {
        (Some((_, vline)), None) => {
            cx.diags.error(*vline, "bind verify без ca-file: UniProxy проверяет клиентские сертификаты по CA из файла");
            false
        }
        (None, Some(_)) => {
            cx.diags.warn(line, "bind ca-file без verify required|optional не используется: клиентские сертификаты не запрашиваются");
            true
        }
        (None, None) => {
            if let Some((_, line)) = &b.crl_file {
                cx.diags.warn(*line, "bind crl-file без verify required|optional не используется: клиентские сертификаты не запрашиваются");
            }
            true
        }
        (Some(_), Some(_)) => true,
    }
}
