//! `tcp-check connect` and `http-check connect` with their options (parse_tcpcheck_connect).
//! Without `default` a connect is plain text, as HAProxy makes it: `ssl` turns TLS on, and the
//! TLS and PROXY header of the check's own parameters are used only with `default`.

use super::check_list::{Item, RuleKind};
use super::Ctx;
use crate::lexer::Word;
use std::net::IpAddr;
use uniproxy_config::model::LinkConnect;

/// `connect [options]` of a list, as an item; `None` after an error, which is told at `line`.
/// `pending` is the `comment` before it: HAProxy gives it to the connect unless the connect has its
/// own.
pub(super) fn connect(args: &[Word], http: bool, pending: Option<String>, line: usize, cx: &mut Ctx<'_>) -> Option<Item> {
    let kind = match parse(args, http, cx.socks4) {
        Ok((mut link, h2)) => {
            if link.comment.is_none() {
                link.comment = pending;
            }
            RuleKind::Connect(link, h2)
        }
        Err(msg) => {
            cx.diags.error(line, msg);
            return None;
        }
    };
    Some(Item { line, http, kind })
}

/// `socks4`: there are servers behind a SOCKS4 proxy.
fn parse(args: &[Word], http: bool, socks4: bool) -> Result<(LinkConnect, Option<bool>), String> {
    let mut o = Opts::default();
    let mut i = 0;
    while let Some(word) = args.get(i) {
        let kw = word.text.as_str();
        let value = || args.get(i + 1).map(|w| w.text.as_str()).ok_or_else(|| format!("'{kw}' expects a value as argument."));
        match kw {
            "default" => o.default = true,
            "send-proxy" => o.send_proxy = true,
            "via-socks4" => o.via_socks4 = true,
            // A check closes its connections in this way anyway.
            "linger" => {}
            "ssl" => o.ssl = true,
            "port" => {
                let v = value()?;
                (o.port, o.port_expr) = port(v)?;
                i += 1;
            }
            "addr" => {
                let v = value()?;
                o.at = Some(place(v)?);
                i += 1;
            }
            "sni" => {
                o.sni = Some(value()?.to_string());
                i += 1;
            }
            "alpn" => {
                let v = value()?;
                o.alpn = Some(protocols(v).ok_or_else(|| format!("'alpn' {v}: names of protocols with commas between them are expected."))?);
                i += 1;
            }
            "comment" => {
                o.comment = Some(value()?.to_string());
                i += 1;
            }
            "proto" => {
                let v = value()?;
                match v {
                    // The bytes as they are, which is what a TCP check sends.
                    "none" if !http => {}
                    _ if !http => return Err("'proto' other than none is not supported in tcp-check connect: the check is TCP only.".into()),
                    "h2" => o.h2 = Some(true),
                    "h1" => o.h2 = Some(false),
                    _ => return Err(format!("'proto' {v} is not supported in http-check connect (UniProxy checks with h2 or HTTP/1.1).")),
                }
                i += 1;
            }
            other => {
                return Err(format!("expects 'comment', 'port', 'addr', 'send-proxy', 'ssl', 'sni', 'alpn' or 'via-socks4', 'linger', 'default' but got '{other}' as argument."));
            }
        }
        i += 1;
    }
    o.finish(socks4)
}

#[derive(Default)]
struct Opts {
    default: bool,
    port: Option<u16>,
    port_expr: Option<String>,
    /// `addr`, which may have a port: that counts if `port` gives none.
    at: Option<(IpAddr, Option<u16>)>,
    ssl: bool,
    sni: Option<String>,
    alpn: Option<String>,
    send_proxy: bool,
    via_socks4: bool,
    comment: Option<String>,
    h2: Option<bool>,
}

impl Opts {
    fn finish(self, socks4: bool) -> Result<(LinkConnect, Option<bool>), String> {
        // `default` alone is the check's own connection; with other options it is the check's
        // parameters for what they do not set, which the model cannot tell apart from unset.
        // The model has one of the two: an expression that gives no port leaves that of the address in HAProxy.
        let port = self.port.or(self.at.and_then(|(_, port)| port).filter(|_| self.port_expr.is_none()));
        if self.port_expr.is_some() && self.at.is_some_and(|(_, port)| port.is_some()) {
            return Err("'port' with an expression and 'addr' with a port of its own are not converted together.".into());
        }
        let others = port.is_some() || self.port_expr.is_some() || self.at.is_some() || self.ssl || self.sni.is_some() || self.alpn.is_some() || self.send_proxy || (self.via_socks4 && socks4) || self.comment.is_some();
        if self.alpn.is_some() && !self.ssl && !self.default {
            return Err("'alpn' needs 'ssl': without TLS HAProxy does not use it.".into());
        }
        let link = if self.default && !others {
            LinkConnect { default: true, ..LinkConnect::default() }
        } else {
            LinkConnect {
                default: false,
                port,
                port_expr: self.port_expr,
                addr: self.at.map(|(ip, _)| ip),
                tls: if self.default { self.ssl.then_some(true) } else { Some(self.ssl) },
                sni: self.sni,
                alpn: self.alpn,
                send_proxy: if self.default { self.send_proxy.then_some(true) } else { Some(self.send_proxy) },
                socks4: if self.default { self.via_socks4.then_some(true) } else { Some(self.via_socks4) }.filter(|_| socks4),
                comment: self.comment,
            }
        };
        Ok((link, self.h2))
    }
}

/// `port`: a number from 1 to 65535, or an expression.
fn port(v: &str) -> Result<(Option<u16>, Option<String>), String> {
    match v.parse::<u16>() {
        Ok(p) if p >= 1 => Ok((Some(p), None)),
        _ if v.bytes().all(|b| b.is_ascii_digit()) => Err(format!("'port' expects a valid TCP port (from range 1 to 65535), got {v}.")),
        _ => match uniproxy_acl::cond::AclSet::new().expr(v) {
            Ok(_) => Ok((None, Some(v.to_string()))),
            Err(e) => Err(format!("'port' {v}: {}", e.message)),
        },
    }
}

/// `addr`: an IP address, with a port or without.
fn place(v: &str) -> Result<(IpAddr, Option<u16>), String> {
    if let Ok(at) = v.parse::<std::net::SocketAddr>() {
        return Ok((at.ip(), Some(at.port()).filter(|port| *port > 0)));
    }
    let ip = v.trim_start_matches('[').trim_end_matches(']').parse();
    ip.map(|ip| (ip, None)).map_err(|_| format!("'addr' {v}: only an IP address is supported, not a name."))
}

/// The list of `alpn`, if it is one.
pub(super) fn protocols(v: &str) -> Option<String> {
    let good = v.split(',').all(|name| (1..=255).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_graphic()));
    good.then(|| v.to_string())
}
