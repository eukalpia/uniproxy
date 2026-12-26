//! The access log of the TCP listeners: a line for each connection, when it is over.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::{Ctx, FrontConn, StickTables, Timers, TlsSession};
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_addr::Addr;
use uniproxy_config::log_routes::LineRoute;
use uniproxy_config::model::{LogFormat, TcpLogging};
use uniproxy_core::gate::Gate;
use uniproxy_core::lb::{Pool, Server};
use uniproxy_core::meter::Meter;
use uniproxy_core::greeting::ClientTls;
use uniproxy_core::client_ctx::front_conn;
use uniproxy_core::tcp_rules::Place;
use uniproxy_core::visit::{Journal, Visit};
use uniproxy_http::failure_log::FailureLog;
use uniproxy_http::log_line::{JsonFields, Profiles};
use uniproxy_log::{AccessRecord, Level, LogHandle, format_default, format_json_with, is_anomaly};
use uniproxy_rules::{LogFmt, LogLevel};
use uniproxy_rules::logfmt::{LogInfo, builtin};

/// The line of a connection, and the structured data of its syslog copy.
pub(crate) struct TcpFormat {
    line: TcpLine,
    /// `log.format_sd`, compiled. `None` when it is not set.
    sd: Option<LogFmt>,
    /// The lines of clients that got no further than their TLS handshake or PROXY header.
    failures: FailureLog,
}

enum TcpLine {
    Default,
    Json(JsonFields),
    Haproxy(LogFmt),
}

impl TcpFormat {
    /// The layout of one listener, from its route (see `uniproxy_config::log_routes`).
    pub(crate) fn compile(route: &LineRoute, separate_errors: bool, acls: &AclSet) -> Result<TcpFormat, String> {
        let line = match &route.format {
            LogFormat::Default => TcpLine::Default,
            LogFormat::Json => TcpLine::Json(JsonFields::compile(route, acls)?),
            LogFormat::Haproxy(text) => {
                let text = match text.as_str() {
                    "tcplog" => builtin::TCPLOG,
                    "clf" => builtin::TCPLOG_CLF,
                    custom => custom,
                };
                TcpLine::Haproxy(LogFmt::compile_log(text, acls).map_err(|e| format!("log.tcp_format: {e}"))?)
            }
        };
        let sd = route.format_sd.as_deref().map(|text| LogFmt::compile_sd(text, acls).map_err(|e| format!("log.format_sd: {e}"))).transpose()?;
        Ok(TcpFormat { line, sd, failures: FailureLog::of(&route.error_format, route.format_sd.as_deref(), separate_errors, acls)? })
    }
}

/// What the log says of a listener.
pub(crate) struct Listener {
    pub name: String,
    pub pool: Arc<Pool>,
    /// The routes: their names as the log shows them (`<listener>/<route>`), and their pools.
    pub routes: Vec<(String, Arc<Pool>)>,
    pub gate: Arc<Gate>,
    pub meter: Meter,
    pub logging: TcpLogging,
    /// `log.separate_errors`: lines about something that went wrong have the level `err`.
    pub separate_errors: bool,
}

/// Where the lines of a listener go: its own handle, the lists it sends to (`to`), and the named
/// lists (for `do-log to`).
pub(crate) struct Route {
    pub logger: usize,
    pub to: Vec<usize>,
    pub named: Arc<Vec<(String, usize)>>,
}

/// Writes the connections of `listener` to `log`, and the `do-log` lines that its rules asked for
/// before each of them (a profile's line, or the listener's own line without a profile).
pub(crate) fn journal(listener: Listener, format: Arc<TcpFormat>, logs: Rc<Vec<LogHandle>>, route: Route, profiles: Arc<Profiles>) -> Journal {
    let reused = RefCell::new((Vec::with_capacity(256), Vec::new(), Scratch::default()));
    Rc::new(move |visit| {
        let Some(log) = logs.get(route.logger) else { return };
        let mut buffers = reused.borrow_mut();
        // `do-log` lines come first: the rules asked for them while the connection went on.
        for (profile, phase, names) in &visit.asked {
            let (out, tagged) = match profile.as_deref().map(|name| profiles.of(name, *phase)) {
                Some(Some(out)) if out.drop => continue,
                Some(Some(out)) => (out.format.as_ref(), out.handle),
                _ => (None, None),
            };
            // `do-log to` writes to its lists only; a tagged profile to its tag's handle; otherwise to the
            // listener's own log and its lists.
            let targets: Vec<usize> = if !names.is_empty() {
                names.iter().filter_map(|n| route.named.iter().find(|(m, _)| m == n).map(|(_, h)| *h)).collect()
            } else if let Some(handle) = tagged {
                vec![handle]
            } else {
                std::iter::once(route.logger).chain(route.to.iter().copied()).collect()
            };
            for handle in targets {
                if let Some(to) = logs.get(handle) {
                    write_line(to, &listener, &format, out, Level::Info, visit, &mut buffers);
                }
            }
        }
        if visit.refused {
            return;
        }
        if let Some(error) = visit.lost {
            if !(listener.logging.dontlog_null && error.left()) {
                format.failures.write(log, &listener.name, visit.ends, error);
            }
            return;
        }
        let Some(level) = level(&listener, visit) else { return };
        write_line(log, &listener, &format, None, level, visit, &mut buffers);
        for &handle in &route.to {
            if let Some(to) = logs.get(handle) {
                write_line(to, &listener, &format, None, level, visit, &mut buffers);
            }
        }
    })
}

/// Writes one line of a connection: the listener's own, or `over` (a profile's format) in its place.
fn write_line(log: &LogHandle, listener: &Listener, format: &TcpFormat, over: Option<&LogFmt>, level: Level, visit: &Visit, buffers: &mut (Vec<u8>, Vec<u8>, Scratch)) {
    let seen = Seen { listener, visit, ended: SystemTime::now(), lasted: visit.since.elapsed() };
    let (text, sd_text, scratch) = buffers;
    text.clear();
    sd_text.clear();
    match (over, &format.line) {
        (Some(line), _) => line.render_log(&seen, &seen, scratch, text),
        (None, TcpLine::Haproxy(line)) => line.render_log(&seen, &seen, scratch, text),
        (None, TcpLine::Json(fields)) => fields.render(&seen, &seen, scratch, text),
        (None, TcpLine::Default) => {}
    }
    if let Some(sd) = format.sd.as_ref().filter(|_| log.wants_sd()) {
        sd.render_log(&seen, &seen, scratch, sd_text);
    }
    let custom = over.is_some();
    log.log_sd_at(
        level,
        |lb| lb.push_logline(sd_text),
        |line| match (&format.line, custom) {
            (_, true) => line.push_logline(text),
            (TcpLine::Default, false) => format_default(&seen.record(), line),
            (TcpLine::Json(_), false) => format_json_with(&seen.record(), text, line),
            (TcpLine::Haproxy(_), false) => line.push_logline(text),
        },
    );
}

/// The level of the line; `None`: there is none.
fn level(listener: &Listener, visit: &Visit) -> Option<Level> {
    // Silence is how datagrams end.
    let is_usual = visit.datagrams.is_some() && visit.end == "cD";
    let anomaly = !is_usual && is_anomaly(visit.end, visit.retries);
    let logging = &listener.logging;
    if logging.dontlog_normal && !anomaly || logging.dontlog_null && visit.up.get() == 0 {
        return None;
    }
    LogLevel::of_line(visit.said.level, anomaly, listener.separate_errors)
}

/// A connection that is over.
struct Seen<'a> {
    listener: &'a Listener,
    visit: &'a Visit,
    ended: SystemTime,
    lasted: Duration,
}

impl Seen<'_> {
    fn tls(&self) -> Option<&ClientTls> {
        self.visit.tls.as_ref()
    }

    fn server(&self) -> Option<&Server> {
        self.visit.server.as_ref().map(|seat| &**seat.server())
    }

    /// The pool that took the connection.
    fn pool(&self) -> &Pool {
        match self.listener.routes.get(self.visit.pool.wrapping_sub(1)) {
            Some((_, pool)) if self.visit.pool > 0 => pool,
            _ => &self.listener.pool,
        }
    }

    fn place(&self) -> Place<'_> {
        Place { gate: &self.listener.gate, pool: self.pool(), meter: &self.listener.meter }
    }

    /// There is no request, and so no idle time either; the data flows from the connection on.
    fn times(&self) -> Timers {
        let ended = self.ended.duration_since(UNIX_EPOCH).unwrap_or_default();
        // A connection that never came to be has no time of its own.
        let connect = self.visit.connect.filter(|_| self.visit.was_served());
        let before = self.visit.greeted + self.visit.queued.unwrap_or_default() + connect.unwrap_or_default();
        Timers {
            accepted: ended.saturating_sub(self.lasted),
            handshake: Some(ms(self.visit.greeted)),
            queue: self.visit.queued.map(ms),
            connect: connect.map(ms),
            data: connect.map(|_| ms(self.lasted.saturating_sub(before))),
            active: Some(ms(self.lasted.saturating_sub(self.visit.greeted))),
            total: Some(ms(self.lasted)),
            ..Timers::default()
        }
    }

    /// 1 if the client was on a server: it has left it by now, but the line counts it.
    fn served(&self) -> u64 {
        u64::from(self.visit.was_served())
    }

    fn record(&self) -> AccessRecord<'_> {
        AccessRecord {
            ts: self.ended,
            client: self.visit.ends.client,
            frontend: &self.listener.name,
            backend: &self.listener.name,
            server: self.server().map(Server::addr),
            request: None,
            bytes_in: self.visit.up.get(),
            bytes_out: self.visit.down.get(),
            datagrams: self.visit.datagrams.map(|[up, down]| (up, down)),
            duration: self.lasted,
            termination: self.visit.end,
        }
    }
}

fn ms(d: Duration) -> i64 {
    d.as_millis() as i64
}

impl LogInfo for Seen<'_> {
    fn local_utc_offset(&self) -> i32 {
        uniproxy_io::utc_offset_secs(self.accept_date().map_or(0, |d| d.secs))
    }
    fn timers(&self) -> Option<Timers> {
        Some(self.times())
    }
    /// (HAProxy writes 0 for what is not HTTP.)
    fn status(&self) -> Option<u32> {
        Some(0)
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
    fn frontend_ssl(&self) -> bool {
        self.tls().is_some()
    }
    fn ssl_cipher(&self) -> Option<&[u8]> {
        self.tls()?.session?.cipher.map(str::as_bytes)
    }
    fn ssl_version(&self) -> Option<&[u8]> {
        self.tls()?.session.map(|s| s.protocol.as_bytes())
    }
    fn backend_name(&self) -> Option<&[u8]> {
        match self.listener.routes.get(self.visit.pool.wrapping_sub(1)) {
            Some((name, _)) if self.visit.pool > 0 => Some(name.as_bytes()),
            _ => self.frontend_name(),
        }
    }
    /// `<NOSRV>` when the connection never reached a server, as HAProxy writes it.
    fn server_name(&self) -> Option<&[u8]> {
        Some(self.server().map_or(&b"<NOSRV>"[..], |s| s.name().as_bytes()))
    }
    fn term_state(&self) -> Option<[u8; 2]> {
        self.visit.end.as_bytes().try_into().ok()
    }
    fn actconn(&self) -> Option<u64> {
        Some(self.listener.gate.global().open() as u64)
    }
    fn feconn(&self) -> Option<u64> {
        Some(self.listener.gate.open() as u64)
    }
    fn beconn(&self) -> Option<u64> {
        Some(self.pool().servers().iter().map(|s| u64::from(s.active())).sum::<u64>() + self.served())
    }
    fn srv_conn(&self) -> Option<u64> {
        Some(self.server().map_or(0, |s| u64::from(s.active())) + self.served())
    }
    /// A listener has no server of its own choice to wait for.
    fn srv_queue(&self) -> Option<u64> {
        Some(0)
    }
    fn backend_queue(&self) -> Option<u64> {
        Some(self.visit.ahead as u64)
    }
    fn retries(&self) -> Option<u32> {
        Some(self.visit.retries)
    }
    fn request_captures(&self) -> usize {
        self.visit.said.captures.len()
    }
    fn request_capture(&self, i: usize) -> Option<Cow<'_, [u8]>> {
        self.visit.said.captures.get(i)?.as_deref().map(Cow::Borrowed)
    }
    fn pid(&self) -> Option<u32> {
        Some(std::process::id())
    }
    fn client_addr(&self) -> Option<Addr> {
        Some(self.visit.ends.client)
    }
    fn frontend_addr(&self) -> Option<Addr> {
        self.visit.ends.local
    }
    fn server_addr(&self) -> Option<Addr> {
        self.server().map(Server::addr)
    }
}

/// `%[...]` in the format sees the addresses, the times, the counters and how it went.
impl Ctx for Seen<'_> {
    fn src(&self) -> Option<SocketAddr> {
        self.visit.ends.client.inet()
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.visit.ends.local?.inet()
    }
    fn ssl_fc(&self) -> bool {
        self.tls().is_some()
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.tls()?.sni.as_deref().map(str::as_bytes)
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.tls()?.alpn.as_deref()
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        self.tls()?.cert.as_deref()
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        self.tls()?.own_cert()
    }
    fn tls_session(&self) -> Option<TlsSession> {
        self.tls()?.session
    }
    fn front_conn(&self) -> Option<FrontConn> {
        Some(front_conn(self.visit.announced.as_ref()))
    }
    fn timers(&self) -> Option<Timers> {
        Some(self.times())
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.place().counter(name, arg)
    }
    fn stick_tables(&self) -> Option<&dyn StickTables> {
        self.visit.stick.as_deref().map(|s| s as &dyn StickTables)
    }
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        self.visit.vars.get(name)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        let bytes = |n: &Cell<u64>| Some(Sample::Int(i64::try_from(n.get()).unwrap_or(i64::MAX)));
        match which {
            Fact::Announced(kind) => Some(Sample::Str(self.visit.announced.as_ref()?.get(kind)?.into())),
            Fact::ClientHello | Fact::ClientChain | Fact::ClientRoot | Fact::CrtName | Fact::ClientKey(_) => self.tls()?.fact(which),
            Fact::ClientPath(_) | Fact::ClientSyn | Fact::ClientGlitches | Fact::ClientStreams => self.visit.session.fact(which),
            Fact::ServerPath(what) => uniproxy_core::path::sample(&self.visit.to_server?.path(), what),
            // The way of plain bytes: nothing to go against, and one user.
            Fact::ServerGlitches => self.visit.to_server.map(|_| Sample::Int(0)),
            Fact::ServerStream => self.visit.to_server.map(|_| Sample::Int(0)),
            Fact::ServerStreams => self.visit.to_server.map(|_| Sample::Int(1)),
            Fact::Cost(what) => uniproxy_core::task_cost::sample(what),
            Fact::ServerName => Some(Sample::Str(self.server()?.name().as_bytes().into())),
            Fact::PriorityClass => Some(Sample::Int(self.visit.priority.class().into())),
            Fact::PriorityOffset => Some(Sample::Int(self.visit.priority.offset_ms().into())),
            Fact::Retries => Some(Sample::Int(i64::from(self.visit.retries))),
            Fact::End => Some(Sample::Str(self.visit.end.as_bytes().into())),
            Fact::QueuedForBackend => Some(Sample::Int(self.visit.ahead as i64)),
            // Nothing is changed on the way.
            Fact::FromClient | Fact::ToServer => bytes(&self.visit.up),
            Fact::FromServer | Fact::ToClient => bytes(&self.visit.down),
            _ => self.place().fact(which),
        }
    }
    fn capture_req(&self, slot: usize) -> Option<Cow<'_, [u8]>> {
        self.request_capture(slot)
    }
}
