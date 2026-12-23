//! The access log of the TCP listeners: a line for each connection, when it is over.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_config::model::{LogFormat, TcpLogging};
use uniproxy_core::lb::{Pool, Server};
use uniproxy_core::meter::Meter;
use uniproxy_core::visit::{Journal, Visit};
use uniproxy_log::{AccessRecord, Level, LogHandle, format_default, format_json, is_anomaly};
use uniproxy_rules::{LogFmt, LogLevel};
use uniproxy_rules::logfmt::{LogInfo, LogTime, builtin};

pub(crate) enum TcpFormat {
    Default,
    Json,
    Haproxy(LogFmt),
}

impl TcpFormat {
    pub(crate) fn compile(format: &LogFormat, acls: &AclSet) -> Result<TcpFormat, String> {
        let text = match format {
            LogFormat::Default => return Ok(TcpFormat::Default),
            LogFormat::Json => return Ok(TcpFormat::Json),
            LogFormat::Haproxy(text) => text.as_str(),
        };
        let text = match text {
            "tcplog" => builtin::TCPLOG,
            "clf" => builtin::TCPLOG_CLF,
            custom => custom,
        };
        LogFmt::compile_log(text, acls).map(TcpFormat::Haproxy).map_err(|e| format!("log.tcp_format: {e}"))
    }
}

/// What the log says of a listener.
pub(crate) struct Listener {
    pub name: String,
    pub pool: Arc<Pool>,
    pub meter: Meter,
    pub logging: TcpLogging,
    /// `log.separate_errors`: lines about something that went wrong have the level `err`.
    pub separate_errors: bool,
}

/// Writes the connections of `listener` to `log`.
pub(crate) fn journal(listener: Listener, format: Arc<TcpFormat>, log: Rc<LogHandle>) -> Journal {
    let reused = RefCell::new((Vec::with_capacity(256), Scratch::default()));
    Rc::new(move |visit| {
        let Some(level) = level(&listener, visit) else { return };
        let seen = Seen { listener: &listener, visit, ended: SystemTime::now(), lasted: visit.since.elapsed() };
        match &*format {
            TcpFormat::Default => log.log_at(level, |line| format_default(&seen.record(), line)),
            TcpFormat::Json => log.log_at(level, |line| format_json(&seen.record(), line)),
            TcpFormat::Haproxy(format) => {
                let (text, scratch) = &mut *reused.borrow_mut();
                text.clear();
                format.render_log(&seen, &seen, scratch, text);
                log.log_at(level, |line| line.push_logline(text));
            }
        }
    })
}

/// The level of the line; `None`: there is none.
fn level(listener: &Listener, visit: &Visit) -> Option<Level> {
    let anomaly = is_anomaly(visit.end, visit.retries);
    let logging = &listener.logging;
    if logging.dontlog_normal && !anomaly || logging.dontlog_null && visit.up.get() == 0 {
        return None;
    }
    LogLevel::of_line(visit.log_level, anomaly, listener.separate_errors)
}

/// A connection that is over.
struct Seen<'a> {
    listener: &'a Listener,
    visit: &'a Visit,
    ended: SystemTime,
    lasted: Duration,
}

impl Seen<'_> {
    fn server(&self) -> Option<&Server> {
        self.listener.pool.servers().get(self.visit.server?).map(|s| &**s)
    }

    fn record(&self) -> AccessRecord<'_> {
        AccessRecord {
            ts: self.ended,
            client: self.visit.client,
            frontend: &self.listener.name,
            backend: &self.listener.name,
            server: self.server().map(Server::addr),
            request: None,
            bytes_in: self.visit.up.get(),
            bytes_out: self.visit.down.get(),
            duration: self.lasted,
            termination: self.visit.end,
        }
    }
}

fn ms(d: Duration) -> i64 {
    d.as_millis() as i64
}

impl LogInfo for Seen<'_> {
    fn accept_date(&self) -> Option<LogTime> {
        let at = (self.ended - self.lasted).duration_since(UNIX_EPOCH).ok()?;
        Some(LogTime { secs: at.as_secs() as i64, millis: at.subsec_millis() })
    }
    fn local_utc_offset(&self) -> i32 {
        uniproxy_io::utc_offset_secs(self.accept_date().map_or(0, |d| d.secs))
    }
    fn t_handshake(&self) -> Option<i64> {
        Some(0)
    }
    fn t_queue(&self) -> Option<i64> {
        self.visit.queued.map(ms)
    }
    fn t_connect(&self) -> Option<i64> {
        // A connection that never came to be has no time of its own.
        self.visit.connect.filter(|_| !matches!(self.visit.end, "SC" | "sC" | "KC")).map(ms)
    }
    fn t_total(&self) -> Option<i64> {
        Some(ms(self.lasted))
    }
    fn t_user(&self) -> Option<i64> {
        self.t_total()
    }
    fn bytes_read(&self) -> Option<u64> {
        Some(self.visit.down.get())
    }
    fn bytes_uploaded(&self) -> Option<u64> {
        Some(self.visit.up.get())
    }
    fn frontend_name(&self) -> Option<&[u8]> {
        Some(self.listener.name.as_bytes())
    }
    fn backend_name(&self) -> Option<&[u8]> {
        self.frontend_name()
    }
    fn server_name(&self) -> Option<&[u8]> {
        self.server().map(|s| s.name().as_bytes())
    }
    fn term_state(&self) -> Option<[u8; 2]> {
        self.visit.end.as_bytes().try_into().ok()
    }
    fn actconn(&self) -> Option<u64> {
        Some((uniproxy_http::live_connections() + uniproxy_core::tcp::live_connections()) as u64)
    }
    fn feconn(&self) -> Option<u64> {
        Some(self.listener.meter.connections())
    }
    fn beconn(&self) -> Option<u64> {
        Some(self.listener.pool.servers().iter().map(|s| u64::from(s.active())).sum())
    }
    fn srv_conn(&self) -> Option<u64> {
        Some(self.server().map_or(0, |s| u64::from(s.active())))
    }
    fn retries(&self) -> Option<u32> {
        Some(self.visit.retries)
    }
    fn pid(&self) -> Option<u32> {
        Some(std::process::id())
    }
    fn client_addr(&self) -> Option<SocketAddr> {
        Some(self.visit.client)
    }
    fn frontend_addr(&self) -> Option<SocketAddr> {
        self.visit.local
    }
    fn server_addr(&self) -> Option<SocketAddr> {
        self.server().map(Server::addr)
    }
}

/// `%[...]` in the format sees the addresses.
impl Ctx for Seen<'_> {
    fn src(&self) -> Option<SocketAddr> {
        Some(self.visit.client)
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.visit.local
    }
}
