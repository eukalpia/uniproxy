//! `bind` parameters that go to the listener socket, to client certificate checks (verify,
//! ca-file) and to the TLS settings of the listener.
use super::Ctx;
use super::tls_lists::Lists;
use super::tls_versions::Versions;
use crate::lexer::Word;
use crate::time;
use std::path::PathBuf;
use std::time::Duration;
use uniproxy_config::model::{Address, CertErrors, CipherOrder, Ignored, ListenOptions, SaveSyn, TlsPolicy};
use uniproxy_config::value;

#[derive(Debug, Clone, Default)]
pub struct BindExtra {
    pub sock: ListenOptions,
    pub verify: Option<(bool, usize)>,
    pub ca_file: Option<(String, usize)>,
    pub versions: Versions,
    /// `ciphers`, `ciphersuites` and `curves`.
    pub lists: Lists,
    /// `prefer-client-ciphers`: among the suites of both, the client's first one is taken.
    pub client_ciphers: bool,
    /// `tls-tickets` (true) or `no-tls-tickets` (false).
    pub tickets: Option<(bool, usize)>,
    /// `tls-ticket-keys FILE`, with its line.
    pub ticket_keys: Option<(String, usize)>,
    /// `alpn`: only TCP listeners have a choice of protocols.
    pub alpn: Vec<String>,
    /// Explicit `no-alpn` on the bind line.
    pub no_alpn: bool,
    /// `strict-sni` (true) or `no-strict-sni` (false).
    pub strict_sni: Option<(bool, usize)>,
    /// `crl-file`: the CRL that checks client certificates against `ca-file`.
    pub crl_file: Option<(String, usize)>,
    /// `no-ca-names`, with its line: the certificate request names no CA of `ca-file`.
    pub no_ca_names: Option<usize>,
    /// `ca-verify-file`, with its line: CAs that complete a chain and are not named to the client.
    pub ca_verify: Option<(String, usize)>,
    /// `allow-0rtt`, with its line.
    pub early_data: Option<usize>,
    /// `crt-ignore-err` and `ca-ignore-err`, with the line of the last one.
    pub ignored: Option<(Ignored, usize)>,
}

impl BindExtra {
    /// The settings that a bind with `ssl` takes from `ssl-default-bind-*` where its own line says
    /// nothing.
    pub(super) fn take_defaults(&mut self, d: &BindExtra) {
        self.versions = self.versions.or(d.versions);
        self.lists = self.lists.or(&d.lists);
        self.client_ciphers |= d.client_ciphers;
        self.tickets = self.tickets.or(d.tickets);
        self.strict_sni = self.strict_sni.or(d.strict_sni);
    }

    /// Whether the line says how its TLS is to be.
    pub(super) fn has_tls_settings(&self) -> bool {
        self.versions.is_set()
            || self.lists.is_set()
            || self.client_ciphers
            || self.tickets.is_some()
            || self.ticket_keys.is_some()
            || self.strict_sni.is_some()
            || !self.alpn.is_empty()
            || self.no_alpn
    }

    /// What the listener of the bind speaks. `None`: no version is left, which is told.
    pub(crate) fn tls_policy(&self, line: usize, cx: &mut Ctx<'_>) -> Option<TlsPolicy> {
        let (min_version, max_version) = self.versions.range(line, cx)?;
        let cipher_suites = self.lists.suites();
        // An order that the administrator wrote is one to keep to, as HAProxy does.
        let ordered = !cipher_suites.is_empty() && !self.client_ciphers;
        let tickets = self.tickets.is_none_or(|(on, _)| on);
        if let Some((_, keys_line)) = &self.ticket_keys
            && !tickets
        {
            cx.diags.error(*keys_line, "tls-ticket-keys вместе с no-tls-tickets: ключи билетов не используются");
            return None;
        }
        Some(TlsPolicy {
            min_version,
            max_version,
            cipher_suites,
            cipher_order: if ordered { CipherOrder::Server } else { CipherOrder::Client },
            curves: self.lists.curves(),
            sigalgs: self.lists.sigalgs(),
            client_sigalgs: self.lists.client_sigalgs(),
            tickets,
            ticket_keys: self.ticket_keys.as_ref().map(|(path, _)| PathBuf::from(path)),
            ..cx.tls_defaults.all.clone()
        })
    }

    /// The options that a socket at `addr` has: HAProxy ignores the others.
    pub(super) fn for_socket(&self, addr: &Address, line: usize, cx: &mut Ctx<'_>) -> BindExtra {
        let all = &self.sock;
        let mut ours = match addr {
            Address::Unix(a) => {
                let mut ours = ListenOptions {
                    backlog: all.backlog,
                    max_connections: all.max_connections,
                    idle_ping: all.idle_ping,
                    proto: all.proto,
                    names: all.names.clone(),
                    ..ListenOptions::default()
                };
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

pub(super) fn option(b: &mut BindExtra, opt: &str, args: &[Word], i: &mut usize, line: usize, cx: &mut Ctx<'_>) -> bool {
    if b.versions.option("bind", opt, args, i, line, cx) || b.lists.option("bind", opt, args, i, line, cx) {
        return true;
    }
    match opt {
        "maxconn" => {
            let v = value(args, i, opt, line, cx);
            if let Some(v) = v.and_then(|v| bounded(v, 1, 10_000_000, opt, line, cx)) {
                b.sock.max_connections = Some(v);
            }
        }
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
        "cc" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.sock.congestion_control = checked(value::parse_congestion(&v.text), opt, line, cx);
            }
        }
        "tcp-md5sig" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.sock.tcp_md5 = checked(value::parse_md5(&v.text), opt, line, cx);
            }
        }
        "idle-ping" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                match time::parse_ms_or_none(&v.text) {
                    Ok(ms) => b.sock.idle_ping = ms.map(Duration::from_millis),
                    Err(e) => cx.diags.error(line, format!("bind idle-ping: {e}")),
                }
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
        "tcp-ss" => {
            let v = value(args, i, opt, line, cx);
            b.sock.save_syn = match v.and_then(|v| bounded(v, 0, 2, opt, line, cx)) {
                Some(1) => Some(SaveSyn::Ip),
                Some(2) => Some(SaveSyn::Ethernet),
                _ => None,
            };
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
        "prefer-client-ciphers" => b.client_ciphers = true,
        "tls-tickets" => b.tickets = Some((true, line)),
        "tls-ticket-keys" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.ticket_keys = Some((v.text.clone(), line));
            }
        }
        "no-tls-tickets" => b.tickets = Some((false, line)),
        "alpn" => {
            if let Some(names) = value(args, i, opt, line, cx) {
                b.alpn = names.text.split(',').map(str::to_string).collect();
                b.no_alpn = false;
                if b.alpn.iter().any(|name| !(1..=255).contains(&name.len())) {
                    cx.diags.error(line, format!("bind alpn \"{}\": имя протокола — от 1 до 255 байт", names.text));
                }
            }
        }
        "no-alpn" => {
            b.alpn.clear();
            b.no_alpn = true;
        }
        "no-ca-names" => b.no_ca_names = Some(line),
        "crl-file" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.crl_file = Some((v.text.clone(), line));
            }
        }
        "ca-verify-file" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                b.ca_verify = Some((v.text.clone(), line));
            }
        }
        "crt-ignore-err" | "ca-ignore-err" => {
            if let Some(list) = value(args, i, opt, line, cx) {
                let errors = cert_errors(&list.text, opt, line, cx);
                let (ignored, at) = b.ignored.get_or_insert_default();
                let set = if opt == "ca-ignore-err" { &mut ignored.ca } else { &mut ignored.leaf };
                (*set, *at) = (*set | errors, line);
            }
        }
        "ca-sign-file" | "ca-sign-pass" | "generate-certificates" => {
            if opt != "generate-certificates" {
                let _ = value(args, i, opt, line, cx);
            }
            cx.diags.error(line, format!("bind: {opt} не переносится: UniProxy не выпускает сертификаты на лету, клиент с любым SNI получил бы новый сертификат"));
        }
        "ktls" => {
            if let Some(v) = value(args, i, opt, line, cx) {
                super::tls_defaults::ktls("bind", &v.text, line, cx);
            }
        }
        // (To go on without it would send the names that ECH hides in the clear again.)
        "ech" => {
            let _ = value(args, i, opt, line, cx);
            cx.diags.error(line, "bind: ech не переносится: rustls умеет ECH только как клиент; уберите ech и записи HTTPS с ключами ECH из DNS");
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

/// The errors of `crt-ignore-err`: `all`, or names and numbers of OpenSSL. One that rustls does not tell apart from others
/// is left out: a client with it is refused, and never let in without the operator having said so.
fn cert_errors(list: &str, opt: &str, line: usize, cx: &mut Ctx<'_>) -> CertErrors {
    let mut all = CertErrors::NONE;
    for word in list.split(',').filter(|word| !word.is_empty()) {
        match CertErrors::read(word).filter(|_| word == "all" || word.starts_with("X509_V_ERR_") || word.starts_with(|c: char| c.is_ascii_digit())) {
            Some(errors) => all = all | errors,
            None if uniproxy_acl::conv::is_x509_error(word) => {
                cx.diags.warn(line, format!("bind {opt}: ошибку {word} rustls не отличает от других, поэтому клиент с ней получит отказ; её пропускает только all в crt-ignore-err и ca-ignore-err вместе"));
            }
            None => cx.diags.error(line, format!("bind {opt} \"{list}\": в OpenSSL нет ошибки {word}")),
        }
    }
    all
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
    if let (Some(nline), None) = (b.no_ca_names, &b.verify) {
        cx.diags.warn(nline, "bind no-ca-names без verify required|optional не используется: клиентские сертификаты не запрашиваются");
    }
    if let (Some((_, line)), None) = (&b.ignored, &b.verify) {
        cx.diags.warn(*line, "bind crt-ignore-err и ca-ignore-err без verify required|optional не используются: клиентские сертификаты не запрашиваются");
    }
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
