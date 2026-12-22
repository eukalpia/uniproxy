//! `bind` parameters that go to the listener socket, to client certificate checks (verify,
//! ca-file) and to the minimum TLS version (ssl-min-ver).
use super::{Ctx};
use crate::lexer::Word;
use crate::time;
use std::time::Duration;
use uniproxy_config::model::{ListenOptions, MinTlsVersion};

#[derive(Debug, Clone, Default)]
pub struct BindExtra {
    pub sock: ListenOptions,
    pub verify: Option<(bool, usize)>,
    pub ca_file: Option<(String, usize)>,
    pub ssl_min: Option<(MinTlsVersion, usize)>,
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

fn bounded(w: Word, lo: u32, hi: u32, opt: &str, line: usize, cx: &mut Ctx<'_>) -> Option<u32> {
    match w.text.parse::<u32>() {
        Ok(v) if (lo..=hi).contains(&v) => Some(v),
        _ => {
            cx.diags.error(line, format!("bind {opt}: ожидалось число от {lo} до {hi}, получено \"{}\"", w.text));
            None
        }
    }
}

fn min_version(v: &str, line: usize, cx: &mut Ctx<'_>) -> Option<MinTlsVersion> {
    match v {
        "TLSv1.2" => Some(MinTlsVersion::Tls12),
        "TLSv1.3" => Some(MinTlsVersion::Tls13),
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
        _ => true,
    }
}
