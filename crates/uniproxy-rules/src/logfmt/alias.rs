//! The aliases of configuration.txt 8.2.6 and the value each one writes, and the log-only
//! sample fetches (`%[fc_err]` and friends) that the 8.2.4 and 8.2.5 formats use.

use std::borrow::Cow;

use uniproxy_addr::Addr;
use crate::uri;

use super::emit::{Sink, Value};
use super::info::{LogInfo, LogTime};
use super::time::{self, DATE_LEN};

/// An alias of the table. Each variant is named by what it writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Alias {
    Origin,
    BytesRead,
    ReqCookie,
    RespCookie,
    Hostname,
    UniqueId,
    Status,
    DateGmt,
    ActiveTime,
    Connect,
    Handshake,
    Idle,
    DateLocal,
    TimeQ,
    RespTime,
    ReqTime,
    Data,
    AcceptSecs,
    Total,
    User,
    Queue,
    BytesUp,
    ActConn,
    Backend,
    BeConn,
    BackendIp,
    BackendPort,
    BackendQueue,
    ClientIp,
    ClientPort,
    Frontend,
    FeConn,
    FrontendIp,
    FrontendPort,
    FrontendXprt,
    ReqHdr,
    ReqHdrList,
    RespHdr,
    RespHdrList,
    Method,
    Path,
    PathOnly,
    Query,
    Uri,
    Version,
    LogCount,
    Millis,
    Pid,
    RequestLine,
    Retries,
    Counter,
    Server,
    SrvConn,
    ServerIp,
    ServerPort,
    SrvQueue,
    SslCipher,
    SslVersion,
    DateMs,
    DateReq,
    DateReqGmt,
    DateReqLocal,
    TermState,
    TermStateCk,
}

const SPACE: &[u8] = b" ";
const TILDE: &[u8] = b"~";
const QUESTION: &[u8] = b"?";
const HTTP_SLASH: &[u8] = b"HTTP/";
const SPACE_HTTP: &[u8] = b" HTTP/";

/// The alias called `name`, if the table has one. `o` (the flag item) is not an alias here.
pub(crate) fn lookup(name: &str) -> Option<Alias> {
    use Alias::*;
    Some(match name {
        "OG" => Origin,
        "B" => BytesRead,
        "CC" => ReqCookie,
        "CS" => RespCookie,
        "H" => Hostname,
        "ID" => UniqueId,
        "ST" => Status,
        "T" => DateGmt,
        "Ta" => ActiveTime,
        "Tc" => Connect,
        "Th" => Handshake,
        "Ti" => Idle,
        "Tl" => DateLocal,
        "Tq" => TimeQ,
        "Tr" => RespTime,
        "TR" => ReqTime,
        "Td" => Data,
        "Ts" => AcceptSecs,
        "Tt" => Total,
        "Tu" => User,
        "Tw" => Queue,
        "U" => BytesUp,
        "ac" => ActConn,
        "b" => Backend,
        "bc" => BeConn,
        "bi" => BackendIp,
        "bp" => BackendPort,
        "bq" => BackendQueue,
        "ci" => ClientIp,
        "cp" => ClientPort,
        "f" => Frontend,
        "fc" => FeConn,
        "fi" => FrontendIp,
        "fp" => FrontendPort,
        "ft" => FrontendXprt,
        "hr" => ReqHdr,
        "hrl" => ReqHdrList,
        "hs" => RespHdr,
        "hsl" => RespHdrList,
        "HM" => Method,
        "HP" => Path,
        "HPO" => PathOnly,
        "HQ" => Query,
        "HU" => Uri,
        "HV" => Version,
        "lc" => LogCount,
        "ms" => Millis,
        "pid" => Pid,
        "r" => RequestLine,
        "rc" => Retries,
        "rt" => Counter,
        "s" => Server,
        "sc" => SrvConn,
        "si" => ServerIp,
        "sp" => ServerPort,
        "sq" => SrvQueue,
        "sslc" => SslCipher,
        "sslv" => SslVersion,
        "t" => DateMs,
        "tr" => DateReq,
        "trg" => DateReqGmt,
        "trl" => DateReqLocal,
        "ts" => TermState,
        "tsc" => TermStateCk,
        _ => return None,
    })
}

/// A log-only sample fetch: a connection error state that `AclSet` does not provide, read from
/// the [`LogInfo`] instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LogSample {
    FcErr,
    SslFcErr { hex: bool },
    SslCErr,
    SslCCaErr,
    SslFcIsResumed,
}

/// Recognises `fc_err`, `ssl_fc_err`, `ssl_c_err`, `ssl_c_ca_err`, `ssl_fc_is_resumed` with an
/// optional `hex` converter (the only one they take). `None` when `text` is no such fetch.
pub(crate) fn log_sample(text: &str) -> Option<Result<LogSample, String>> {
    let (name, conv) = match text.split_once(',') {
        Some((n, c)) => (n, Some(c)),
        None => (text, None),
    };
    let hex = match conv {
        None => false,
        Some("hex") => true,
        Some(other) => {
            return match name {
                "fc_err" | "ssl_fc_err" | "ssl_c_err" | "ssl_c_ca_err" | "ssl_fc_is_resumed" => {
                    Some(Err(format!("unsupported converter '{other}' on '{name}'")))
                }
                _ => None,
            };
        }
    };
    Some(Ok(match name {
        "fc_err" if !hex => LogSample::FcErr,
        "ssl_fc_err" => LogSample::SslFcErr { hex },
        "ssl_c_err" if !hex => LogSample::SslCErr,
        "ssl_c_ca_err" if !hex => LogSample::SslCCaErr,
        "ssl_fc_is_resumed" if !hex => LogSample::SslFcIsResumed,
        "fc_err" | "ssl_c_err" | "ssl_c_ca_err" | "ssl_fc_is_resumed" => {
            return Some(Err(format!("unsupported converter 'hex' on '{name}'")));
        }
        _ => return None,
    }))
}

/// The value of a log-only sample.
pub(crate) fn log_sample_value(sample: LogSample, info: &dyn LogInfo) -> Value<'static> {
    match sample {
        LogSample::FcErr => count(info.fc_err()),
        LogSample::SslFcErr { hex: true } => Value::Hex64(info.ssl_fc_err()),
        LogSample::SslFcErr { hex: false } => count(info.ssl_fc_err()),
        LogSample::SslCErr => count(info.ssl_c_err()),
        LogSample::SslCCaErr => count(info.ssl_c_ca_err()),
        LogSample::SslFcIsResumed => Value::Bool(info.ssl_fc_is_resumed()),
    }
}

fn count(v: Option<u64>) -> Value<'static> {
    Value::Num {
        value: v.map(|v| v as i64),
        timer: false,
        plus: false,
        pad: 0,
        hex: 0,
    }
}

fn timer(v: Option<i64>, plus: bool) -> Value<'static> {
    Value::Num {
        value: v,
        timer: true,
        plus,
        pad: 0,
        hex: 0,
    }
}

/// A counter that prints in hex of `width` digits only with the `X` flag.
fn hex_count(v: Option<u64>, width: usize) -> Value<'static> {
    Value::Num {
        value: v.map(|v| v as i64),
        timer: false,
        plus: false,
        pad: 0,
        hex: width,
    }
}

/// An IP address, or `unix`.
fn host(addr: Option<Addr>) -> Value<'static> {
    match addr {
        Some(Addr::Unix(_)) => Value::Raw(b"unix"),
        addr => Value::Ip(addr.and_then(Addr::ip)),
    }
}

/// A port: decimal, or four hex digits with `X`. A unix socket has 0.
fn port(addr: Option<Addr>) -> Value<'static> {
    Value::Num {
        value: addr.map(|a| i64::from(a.port().unwrap_or(0))),
        timer: false,
        plus: false,
        pad: 0,
        hex: 4,
    }
}

/// `dd/Mmm/yyyy:hh:mm:ss.mmm` or `Missing`.
fn local_ms_value<'b>(buf: &'b mut [u8; DATE_LEN], at: Option<LogTime>, offset: i32) -> Value<'b> {
    match at {
        Some(t) => Value::Raw(time::local_ms(buf, t, offset)),
        None => Value::Missing,
    }
}

/// `dd/Mmm/yyyy:hh:mm:ss +hhmm` or `Missing`.
fn zone_value<'b>(buf: &'b mut [u8; DATE_LEN], at: Option<LogTime>, offset: i32) -> Value<'b> {
    match at {
        Some(t) => Value::Raw(time::with_zone(buf, t, offset)),
        None => Value::Missing,
    }
}

/// Writes the value of `alias` through `s`.
pub(crate) fn write(s: &mut Sink<'_>, info: &dyn LogInfo, alias: Alias) {
    use Alias::*;
    let offset = info.local_utc_offset();
    let accept = || info.accept_date();
    let request = || info.request_date();
    let times = || info.timers().unwrap_or_default();
    let mut buf = [0u8; DATE_LEN];
    match alias {
        // ---- connection addresses
        ClientIp => s.emit(host(info.client_addr())),
        ClientPort => s.emit(port(info.client_addr())),
        FrontendIp => s.emit(host(info.frontend_addr())),
        FrontendPort => s.emit(port(info.frontend_addr())),
        BackendIp => s.emit(host(info.backend_addr())),
        BackendPort => s.emit(port(info.backend_addr())),
        ServerIp => s.emit(host(info.server_addr())),
        ServerPort => s.emit(port(info.server_addr())),

        // ---- dates
        DateMs => s.emit(local_ms_value(&mut buf, accept(), offset)),
        DateGmt => s.emit(zone_value(&mut buf, accept(), 0)),
        DateLocal => s.emit(zone_value(&mut buf, accept(), offset)),
        DateReq => s.emit(local_ms_value(&mut buf, request(), offset)),
        DateReqGmt => s.emit(zone_value(&mut buf, request(), 0)),
        DateReqLocal => s.emit(zone_value(&mut buf, request(), offset)),
        AcceptSecs => s.emit(Value::Num {
            value: accept().map(|t| t.secs),
            timer: false,
            plus: false,
            pad: 0,
            hex: 4,
        }),
        Millis => s.emit(Value::Num {
            value: accept().map(|t| i64::from(t.millis)),
            timer: false,
            plus: false,
            pad: 3,
            hex: 2,
        }),

        // ---- timers, milliseconds
        Handshake => s.emit(timer(times().handshake, false)),
        Idle => s.emit(timer(times().idle, false)),
        ReqTime => s.emit(timer(times().header, false)),
        Queue => s.emit(timer(times().queue, false)),
        Connect => s.emit(timer(times().connect, false)),
        RespTime => s.emit(timer(times().response, false)),
        ActiveTime => s.emit(timer(times().active, info.partial())),
        Data => s.emit(timer(times().data, false)),
        Total => s.emit(timer(times().total, info.partial())),
        User => s.emit(timer(times().user(), info.partial())),
        TimeQ => s.emit(timer(times().request(), false)),

        // ---- status, bytes, counters
        Status => s.emit(Value::Num {
            value: info.status().map(i64::from),
            timer: false,
            plus: false,
            pad: 0,
            hex: 0,
        }),
        BytesRead => s.emit(Value::Num {
            value: info.bytes_read().map(|v| v as i64),
            timer: false,
            plus: info.partial(),
            pad: 0,
            hex: 0,
        }),
        BytesUp => s.emit(count(info.bytes_uploaded())),
        ActConn => s.emit(count(info.actconn())),
        FeConn => s.emit(count(info.feconn())),
        BeConn => s.emit(count(info.beconn())),
        SrvConn => s.emit(count(info.srv_conn())),
        SrvQueue => s.emit(count(info.srv_queue())),
        BackendQueue => s.emit(count(info.backend_queue())),
        Retries => s.emit(Value::Num {
            value: info.retries().map(i64::from),
            timer: false,
            plus: info.redispatched(),
            pad: 0,
            hex: 0,
        }),
        Counter => s.emit(hex_count(info.request_counter(), 4)),
        LogCount => s.emit(hex_count(info.log_counter(), 4)),
        Pid => s.emit(hex_count(info.pid().map(u64::from), 4)),

        // ---- names and identifiers
        Origin => match info.log_origin() {
            Some(origin) => s.emit(Value::Text {
                parts: &[origin.as_bytes()],
                hdr: false,
            }),
            None => s.emit(Value::Missing),
        },
        Frontend => named(s, info.frontend_name()),
        Backend => named(s, info.backend_name()),
        Server => named(s, info.server_name()),
        Hostname => named(s, info.hostname()),
        UniqueId => single(s, info.unique_id()),
        SslCipher => single(s, info.ssl_cipher()),
        SslVersion => single(s, info.ssl_version()),
        FrontendXprt => match info.frontend_name() {
            Some(name) if info.frontend_ssl() => s.emit(Value::Name(&[name, TILDE])),
            name => named(s, name),
        },
        ReqCookie => single(s, info.request_cookie()),
        RespCookie => single(s, info.response_cookie()),

        // ---- termination state (8.5): always two or four characters
        TermState => {
            let ts = info.term_state().unwrap_or(*b"--");
            s.emit(Value::Raw(&ts));
        }
        TermStateCk => {
            let ts = info.term_state().unwrap_or(*b"--");
            let ck = info.term_cookie().unwrap_or(*b"--");
            let all = [ts[0], ts[1], ck[0], ck[1]];
            s.emit(Value::Raw(&all));
        }

        // ---- request line
        Method | Uri | Path | PathOnly | Version | RequestLine if info.bad_request() => single(s, Some(b"<BADREQ>")),
        Method => single(s, info.method()),
        Uri => single(s, info.uri()),
        Path => match info.uri() {
            Some(u) => {
                let p = uri::split(u);
                s.emit(Value::Text {
                    parts: &[p.prefix, p.path],
                    hdr: false,
                });
            }
            None => s.emit(Value::Missing),
        },
        PathOnly => match info.uri() {
            Some(u) => s.emit(Value::Text {
                parts: &[uri::split(u).path],
                hdr: false,
            }),
            None => s.emit(Value::Missing),
        },
        Query => match info.uri() {
            Some(u) => match uri::split(u).query {
                Some(q) => s.emit(Value::Text {
                    parts: &[QUESTION, q],
                    hdr: false,
                }),
                None => s.emit(Value::Text {
                    parts: &[],
                    hdr: false,
                }),
            },
            None => s.emit(Value::Missing),
        },
        Version => match info.http_version() {
            Some(v) => s.emit(Value::Text {
                parts: &[HTTP_SLASH, v],
                hdr: false,
            }),
            None => s.emit(Value::Missing),
        },
        RequestLine => match (info.method(), info.uri()) {
            (Some(m), Some(u)) => match info.http_version() {
                Some(v) => s.emit(Value::Text {
                    parts: &[m, SPACE, u, SPACE_HTTP, v],
                    hdr: false,
                }),
                None => s.emit(Value::Text {
                    parts: &[m, SPACE, u],
                    hdr: false,
                }),
            },
            _ => s.emit(Value::Missing),
        },

        // ---- captured headers and cookies as lists or as `{...}`
        ReqHdr => captures(
            s,
            info.request_captures(),
            |i| info.request_capture(i),
            false,
        ),
        ReqHdrList => captures(
            s,
            info.request_captures(),
            |i| info.request_capture(i),
            true,
        ),
        RespHdr => captures(
            s,
            info.response_captures(),
            |i| info.response_capture(i),
            false,
        ),
        RespHdrList => captures(
            s,
            info.response_captures(),
            |i| info.response_capture(i),
            true,
        ),
    }
}

fn named(s: &mut Sink<'_>, name: Option<&[u8]>) {
    match name {
        Some(name) => s.emit(Value::Name(&[name])),
        None => s.emit(Value::Missing),
    }
}

fn single(s: &mut Sink<'_>, v: Option<&[u8]>) {
    match v {
        Some(bytes) => s.emit(Value::Text {
            parts: &[bytes],
            hdr: false,
        }),
        None => s.emit(Value::Missing),
    }
}

/// `{a|b|...}` for the braces form, or one string per capture for the list form. A capture
/// that is absent prints `-` in a plain list, `""` when quoted.
fn captures<'a>(
    s: &mut Sink<'_>,
    count: usize,
    get: impl Fn(usize) -> Option<Cow<'a, [u8]>>,
    list: bool,
) {
    if count == 0 {
        s.nothing();
        return;
    }
    if list {
        s.list_begin();
        for i in 0..count {
            if i > 0 {
                s.list_sep();
            }
            s.str_begin();
            match get(i) {
                Some(v) => s.str_part(&v, true),
                None if !s.quoted() => s.str_lit(b"-"),
                None => {}
            }
            s.str_end();
        }
        s.list_end();
    } else {
        s.str_begin();
        s.str_lit(b"{");
        for i in 0..count {
            if i > 0 {
                s.str_lit(b"|");
            }
            if let Some(v) = get(i) {
                s.str_part(&v, true);
            }
        }
        s.str_lit(b"}");
        s.str_end();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_names_resolve() {
        assert_eq!(lookup("TR"), Some(Alias::ReqTime));
        assert_eq!(lookup("Tr"), Some(Alias::RespTime));
        assert_eq!(lookup("tsc"), Some(Alias::TermStateCk));
        assert_eq!(lookup("o"), None);
        assert_eq!(lookup("zz"), None);
    }

    #[test]
    fn log_samples_take_only_hex() {
        assert_eq!(log_sample("fc_err"), Some(Ok(LogSample::FcErr)));
        assert_eq!(
            log_sample("ssl_fc_err,hex"),
            Some(Ok(LogSample::SslFcErr { hex: true }))
        );
        assert!(log_sample("ssl_c_err,hex").unwrap().is_err());
        assert_eq!(log_sample("src"), None);
    }
}
