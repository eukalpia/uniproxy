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
                o.port = Some(port(v)?);
                i += 1;
            }
            "addr" => {
                let v = value()?;
                o.addr = Some(ip(v)?);
                i += 1;
            }
            "sni" => {
                o.sni = Some(value()?.to_string());
                i += 1;
            }
            "alpn" => {
                let v = value()?;
                o.alpn = Some(match v {
                    "h2" | "http/1.1" => v.to_string(),
                    _ => return Err(format!("'alpn' : unsupported protocol '{v}' (UniProxy offers h2 and http/1.1).")),
                });
                i += 1;
            }
            "comment" => {
                o.comment = Some(value()?.to_string());
                i += 1;
            }
            "proto" => {
                let v = value()?;
                if !http {
                    return Err("'proto' is not supported in tcp-check connect: the check is TCP only.".into());
                }
                o.h2 = Some(match v {
                    "h2" => true,
                    "h1" => false,
                    _ => return Err(format!("'proto' {v} is not supported in http-check connect (UniProxy checks with h2 or HTTP/1.1).")),
                });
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
    addr: Option<IpAddr>,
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
        let others = self.port.is_some() || self.addr.is_some() || self.ssl || self.sni.is_some() || self.alpn.is_some() || self.send_proxy || (self.via_socks4 && socks4) || self.comment.is_some();
        if self.alpn.is_some() && !self.ssl && !self.default {
            return Err("'alpn' needs 'ssl': without TLS HAProxy does not use it.".into());
        }
        let link = if self.default && !others {
            LinkConnect { default: true, ..LinkConnect::default() }
        } else {
            LinkConnect {
                default: false,
                port: self.port,
                addr: self.addr,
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

/// `port`: a number from 1 to 65535. A sample expression is not supported.
fn port(v: &str) -> Result<u16, String> {
    match v.parse::<u16>() {
        Ok(p) if p >= 1 => Ok(p),
        _ if v.bytes().all(|b| b.is_ascii_digit()) => Err(format!("'port' expects a valid TCP port (from range 1 to 65535), got {v}.")),
        _ => Err(format!("'port' {v}: only a number is supported, a sample expression is not (UniProxy has no port expressions in checks).")),
    }
}

/// `addr`: an IP address, without a port.
fn ip(v: &str) -> Result<IpAddr, String> {
    v.trim_start_matches('[').trim_end_matches(']').parse().map_err(|_| format!("'addr' {v}: only an IP address is supported, not a name or a port."))
}
