//! What is written down about a finished request: statistics and the access log.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;

use uniproxy_acl::ctx::Timers;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_addr::Addr;
use uniproxy_core::lb::{Pool, Server};
use uniproxy_log::{Level, LogHandle, is_anomaly};
use uniproxy_route::SiteId;
use uniproxy_rt as rt;
use uniproxy_rules::{LogFmt, LogLevel};

use crate::client_conn::{ClientConn, Speaks};
use crate::ctx::ConnInfo;
use crate::exchange::Exchange;
use crate::log_line::{Line, LineSpec};
use crate::place::{Known, Place};
use crate::service::Worker;
use crate::timeline::Arrival;
use crate::txn::Txn;

/// The request line for the access log; copied only when logging is on.
pub(crate) struct LogLine {
    pub method: String,
    pub target: String,
    pub version: String,
}

/// What the log has in place of a request that could not be read.
const BADREQ: &str = "<BADREQ>";

impl LogLine {
    /// Of a request whose head never came to its end.
    pub(crate) fn unread() -> LogLine {
        LogLine { method: BADREQ.into(), target: "-".into(), version: String::new() }
    }

    /// From the raw head of an HTTP/1 request (which may be malformed).
    pub(crate) fn of_head(data: &[u8]) -> LogLine {
        let line = data.split(|&b| b == b'\r').next().unwrap_or(b"");
        let mut parts = line.splitn(3, |&b| b == b' ');
        let mut part = |d: &'static [u8]| String::from_utf8_lossy(parts.next().unwrap_or(d)).into_owned();
        LogLine { method: part(b"-"), target: part(b"-"), version: part(b"") }
    }
}

/// What a request got to: a site, if there is one of that name, and one of its routes, unless it
/// was answered before one was chosen.
#[derive(Clone, Copy)]
pub(crate) struct Reached {
    pub site: Option<SiteId>,
    pub route: Option<usize>,
}

/// Records one finished request: counters, its stick-table entries, and the access-log line
/// unless the site's `dontlog_normal` drops it.
pub(crate) fn finished(
    w: &Worker,
    conn: &ClientConn,
    reached: Reached,
    line: Option<&LogLine>,
    ex: &mut Exchange,
    txn: Option<&Txn>,
    came: &Arrival,
) {
    let Reached { site, route } = reached;
    ex.term = conn.session.end(ex.term);
    record_stats(w, conn, route, ex, came);
    if let Some(tracer) = &w.svc.tracing
        && let Some(trace) = txn.and_then(|t| t.trace.as_deref())
    {
        let name = route.map(|r| w.svc.route_names[r].as_str());
        trace.finished(tracer, route, name, conn, ex, came);
    }
    if let Some(t) = txn {
        // Nobody has failed a client that left before there was a response.
        t.stick.answered(if ex.left_early() { 0 } else { ex.status });
        t.stick.moved_so_far(Some(ex.bytes_in), Some(ex.bytes_out.get()));
    } else if let Some(stick) = &conn.stick {
        // A client that was too slow has made no mistake (as in HAProxy).
        stick.refused_request(if ex.status == 408 { 0 } else { ex.status });
    }
    // `do-log` lines come first: the rules wrote them while the request was going on.
    if let (Some(t), Some(logs), Some(line)) = (txn, &w.log, line) {
        let asked = t.do_logs();
        if let Some(spec) = w.svc.log.for_site(site.map(SiteId::index)).filter(|_| !asked.is_empty()) {
            for (profile, phase, to) in asked {
                let out = profile.as_deref().and_then(|name| w.svc.log_profiles.of(name, phase));
                let (format, tagged) = match out {
                    Some(out) if out.drop => continue,
                    Some(out) => (out.format.as_ref(), out.handle),
                    None => (None, None),
                };
                // `do-log to` sends the line to its lists only; a profile with a tag to its tag's handle;
                // otherwise it is the line of the site.
                let targets: Vec<usize> = if !to.is_empty() {
                    to.iter().filter_map(|name| w.svc.log.list_handle(name)).collect()
                } else if let Some(handle) = tagged {
                    vec![handle]
                } else {
                    std::iter::once(spec.handle).chain(spec.to.iter().copied()).collect()
                };
                for handle in targets {
                    if let Some(log) = logs.get(handle) {
                        write_log(w, log, spec, Level::Info, conn, reached, line, ex, txn, came, format);
                    }
                }
            }
        }
    }
    if let (Some(logs), Some(line)) = (&w.log, line)
        && let Some(spec) = w.svc.log.for_site(site.map(SiteId::index))
        && let Some(log) = logs.get(spec.handle)
        && let Some(level) = level(w, site, spec, ex, txn)
    {
        write_log(w, log, spec, level, conn, reached, line, ex, txn, came, None);
        for &handle in &spec.to {
            if let Some(extra) = logs.get(handle) {
                write_log(w, extra, spec, level, conn, reached, line, ex, txn, came, None);
            }
        }
        // `%lc` of the next line counts this one (log.c increments after the line is built).
        if let Some(written) = &w.svc.log.written {
            written[conn.front.index()].fetch_add(1, Relaxed);
        }
    }
    if let Some(t) = txn {
        t.stick.release();
    }
}

/// Whether the exchange went wrong: the line gets the level of an error, and `when(error)` is true.
pub(crate) fn is_anomalous(ex: &Exchange) -> bool {
    ex.status >= 500 || is_anomaly(ex.term, ex.retries)
}

/// The level of the line; `None`: there is none, because a rule says so (`set-log-level silent`),
/// or because nothing went wrong and the site wants to hear of nothing else (`dontlog_normal`).
fn level(w: &Worker, site: Option<SiteId>, spec: &LineSpec, ex: &Exchange, txn: Option<&Txn>) -> Option<Level> {
    let anomaly = is_anomalous(ex);
    if !anomaly && site.is_some_and(|s| w.svc.site_ext[s.index()].options.dontlog_normal) {
        return None;
    }
    LogLevel::of_line(txn.and_then(Txn::log_level), anomaly, spec.separate_errors)
}

fn record_stats(w: &Worker, conn: &ClientConn, route: Option<usize>, ex: &Exchange, came: &Arrival) {
    let now_ms = w.svc.stats.now_ms();
    let fe = w.counters(conn.front);
    fe.request(now_ms);
    fe.response(ex.status);
    fe.bytes_in(ex.bytes_in);
    fe.bytes_out(ex.bytes_out.get());
    let (denied, error) = match ex.status {
        _ if ex.denied => (true, false),
        429 => (true, false),
        400..=499 => (false, matches!(ex.term, "PR" | "PT" | "cR" | "CR")),
        _ => (false, false),
    };
    if denied {
        fe.denied();
    }
    if error {
        fe.error();
    }
    if let Some(socket) = conn.session.counted_at() {
        socket.moved(ex.bytes_in, ex.bytes_out.get());
        denied.then(|| socket.denied());
        error.then(|| socket.error());
    }
    let Some(r) = route else { return };
    count_at_servers(w, r, ex, now_ms, came.active(rt::now()));
}

/// Counts a question of the proxy itself: no client has sent it.
pub(crate) fn count_question(w: &Worker, route: usize, ex: &Exchange, total: std::time::Duration) {
    count_at_servers(w, route, ex, w.svc.stats.now_ms(), total);
}

/// Counts a request at its route and its server.
fn count_at_servers(w: &Worker, r: usize, ex: &Exchange, now_ms: u64, total: std::time::Duration) {
    let apply = |c: uniproxy_stats::BackendCounters<'_>| {
        c.request(now_ms);
        c.bytes_in(ex.bytes_in);
        c.bytes_out(ex.bytes_out.get());
        if ex.status != 0 {
            c.response(ex.status);
        }
        for _ in 0..ex.retries {
            c.retry();
        }
        match ex.term {
            "SC" => c.connect_error(),
            "SH" | "sH" | "sD" => c.response_error(),
            "SD" => {
                c.response_error();
                c.server_abort();
            }
            "CQ" | "CC" | "CH" | "CD" => c.client_abort(),
            _ => {}
        }
        if let Some(d) = ex.stages.connect_time().filter(|_| ex.fresh) {
            c.connect_time(d);
        }
        if let Some(d) = ex.stages.response_time() {
            c.response_time(d);
        }
        c.total_time(total);
    };
    apply(w.stats.backend(w.svc.backend_ids[r]));
    if let Some(tally) = ex.tried.as_ref().and_then(|server| server.tally()) {
        apply(w.stats.server(tally));
    }
}

#[allow(clippy::too_many_arguments)]
fn write_log(
    w: &Worker,
    log: &LogHandle,
    spec: &LineSpec,
    level: Level,
    conn: &ClientConn,
    reached: Reached,
    line: &LogLine,
    ex: &Exchange,
    txn: Option<&Txn>,
    came: &Arrival,
    over: Option<&LogFmt>,
) {
    let (peer, front) = (conn.peer, conn.front);
    let place = Place { w, front, site: reached.site.map(SiteId::index), route: reached.route, as_proxy: false };
    let (method, target, version) = (line.method.as_str(), line.target.as_str(), line.version.as_str());
    // Structured data is only for syslog targets; without them nothing is rendered for it.
    let sd = spec.sd.as_ref().filter(|_| log.wants_sd());
    let fmt = match (over, &spec.line) {
        (Some(f), _) => Some(f),
        (None, Line::Format(f)) => Some(f),
        (None, Line::Default | Line::Json(_)) => None,
    };
    let more = match &spec.line {
        Line::Json(fields) if fmt.is_none() && !fields.is_empty() => Some(fields),
        _ => None,
    };
    let info = (fmt.is_some() || sd.is_some() || more.is_some()).then(|| AccessInfo {
        place,
        method,
        target,
        version,
        ex,
        txn,
        conn: conn.info(),
        speaks: conn.speaks,
        came,
        timers: came.timers(&ex.stages, rt::now()),
    });
    LOG_SCRATCH.with(|cell| {
        let (text, sd_text, scratch) = &mut *cell.borrow_mut();
        text.clear();
        sd_text.clear();
        if let (Some(f), Some(i)) = (fmt, info.as_ref()) {
            f.render_log(&LogCtx(i), i, scratch, text);
        }
        if let (Some(fields), Some(i)) = (more, info.as_ref()) {
            fields.render(&LogCtx(i), i, scratch, text);
        }
        if let (Some(f), Some(i)) = (sd, info.as_ref()) {
            f.render_log(&LogCtx(i), i, scratch, sd_text);
        }
        log.log_sd_at(level, |lb| lb.push_logline(sd_text), |lb| {
            if fmt.is_some() {
                return lb.push_logline(text);
            }
            let rec = uniproxy_log::AccessRecord {
                ts: std::time::SystemTime::now(),
                client: peer,
                frontend: w.svc.gate(front).name(),
                backend: place.backend().unwrap_or("-"),
                server: ex.server,
                request: Some(uniproxy_log::Request { method, path: target, status: ex.status }),
                bytes_in: ex.bytes_in,
                bytes_out: ex.bytes_out.get(),
                datagrams: None,
                duration: came.active(rt::now()),
                termination: ex.term,
            };
            match spec.line {
                Line::Json(_) => uniproxy_log::format_json_with(&rec, text, lb),
                Line::Default | Line::Format(_) => uniproxy_log::format_default(&rec, lb),
            }
        });
    });
}

thread_local! {
    /// The line, the structured data and the sample scratch of the access log, reused per thread.
    static LOG_SCRATCH: std::cell::RefCell<(Vec<u8>, Vec<u8>, uniproxy_acl::conv::Scratch)> =
        std::cell::RefCell::new((Vec::with_capacity(512), Vec::new(), uniproxy_acl::conv::Scratch::default()));
}

/// What the HAProxy log-format aliases see of one exchange.
struct AccessInfo<'a> {
    place: Place<'a>,
    method: &'a str,
    target: &'a str,
    version: &'a str,
    ex: &'a Exchange,
    txn: Option<&'a Txn>,
    conn: ConnInfo<'a>,
    speaks: Speaks,
    came: &'a Arrival,
    timers: Timers,
}

impl AccessInfo<'_> {
    /// `%CC` and `%CS`: the first cookie capture of the site in that direction, as the slot has it.
    fn cookie_capture(&self, response: bool) -> Option<Cow<'_, [u8]>> {
        let site = self.place.site?;
        let specs = &self.place.w.svc.site_ext[site].captures[usize::from(response)].specs;
        let slot = specs.iter().position(|s| s.cookie.is_some())?;
        self.txn?.captured(response, slot)
    }

    /// The last server that was tried.
    fn server(&self) -> Option<&Server> {
        self.ex.tried.as_ref().map(|seat| &**seat.server())
    }

    /// 1 if the request was on a server: it has left it by now, but the line counts it.
    fn reached(&self) -> u64 {
        u64::from(self.ex.served_by.is_some())
    }
}

impl uniproxy_rules::logfmt::LogInfo for AccessInfo<'_> {
    fn local_utc_offset(&self) -> i32 {
        uniproxy_io::utc_offset_secs(self.accept_date().map_or(0, |d| d.secs))
    }
    fn timers(&self) -> Option<Timers> {
        Some(self.timers)
    }
    fn bad_request(&self) -> bool {
        self.method == BADREQ
    }
    fn log_origin(&self) -> Option<&str> {
        Some("txn_close")
    }
    fn ssl_cipher(&self) -> Option<&[u8]> {
        self.conn.session()?.cipher.map(str::as_bytes)
    }
    fn ssl_version(&self) -> Option<&[u8]> {
        self.conn.session().map(|s| s.protocol.as_bytes())
    }
    fn hostname(&self) -> Option<&[u8]> {
        uniproxy_io::hostname().map(str::as_bytes)
    }
    fn status(&self) -> Option<u32> {
        (self.ex.status != 0).then_some(u32::from(self.ex.status))
    }
    fn bytes_read(&self) -> Option<u64> {
        Some(self.ex.bytes_out.get())
    }
    fn bytes_uploaded(&self) -> Option<u64> {
        Some(self.ex.bytes_in)
    }
    fn frontend_name(&self) -> Option<&[u8]> {
        Some(self.place.w.svc.gate(self.place.front).name().as_bytes())
    }
    fn frontend_ssl(&self) -> bool {
        self.conn.tls.is_some()
    }
    fn backend_name(&self) -> Option<&[u8]> {
        Some(self.place.backend().unwrap_or("-").as_bytes())
    }
    fn server_name(&self) -> Option<&[u8]> {
        Some(self.server()?.name().as_bytes())
    }
    fn term_state(&self) -> Option<[u8; 2]> {
        let t = self.ex.term.as_bytes();
        (t.len() == 2).then(|| [t[0], t[1]])
    }
    fn term_cookie(&self) -> Option<[u8; 2]> {
        Some(self.ex.cookies)
    }
    fn actconn(&self) -> Option<u64> {
        Some(self.place.w.svc.global().open() as u64)
    }
    fn feconn(&self) -> Option<u64> {
        Some(self.place.w.svc.gate(self.place.front).open() as u64)
    }
    fn retries(&self) -> Option<u32> {
        Some(self.ex.retries)
    }
    fn redispatched(&self) -> bool {
        self.ex.redispatched
    }
    fn pid(&self) -> Option<u32> {
        Some(std::process::id())
    }
    fn thread_id(&self) -> Option<u32> {
        Some(self.place.w.thread_index as u32)
    }
    fn client_addr(&self) -> Option<Addr> {
        Some(self.conn.peer)
    }
    fn frontend_addr(&self) -> Option<Addr> {
        self.conn.local
    }
    fn server_addr(&self) -> Option<Addr> {
        self.ex.server
    }
    fn backend_addr(&self) -> Option<Addr> {
        self.ex.back.as_ref()?.conn.local_addr.map(Addr::Ip)
    }
    fn request_counter(&self) -> Option<u64> {
        Some(self.came.number)
    }
    fn log_counter(&self) -> Option<u64> {
        let written = self.place.w.svc.log.written.as_ref()?;
        Some(written[self.place.front.index()].load(Relaxed))
    }
    fn beconn(&self) -> Option<u64> {
        let active = |p: &Pool| p.servers().iter().map(|s| u64::from(s.active())).sum::<u64>();
        Some(self.place.pool().map_or(0, active) + self.reached())
    }
    fn srv_conn(&self) -> Option<u64> {
        Some(self.server().map_or(0, |s| u64::from(s.active())) + self.reached())
    }
    fn srv_queue(&self) -> Option<u64> {
        Some(self.ex.ahead.server as u64)
    }
    fn backend_queue(&self) -> Option<u64> {
        Some(self.ex.ahead.pool as u64)
    }
    fn method(&self) -> Option<&[u8]> {
        Some(self.method.as_bytes())
    }
    fn unique_id(&self) -> Option<&[u8]> {
        self.txn?.id()
    }
    fn request_cookie(&self) -> Option<Cow<'_, [u8]>> {
        self.cookie_capture(false)
    }
    fn response_cookie(&self) -> Option<Cow<'_, [u8]>> {
        self.cookie_capture(true)
    }
    fn request_captures(&self) -> usize {
        self.txn.map_or(0, |t| t.captures(false))
    }
    fn request_capture(&self, i: usize) -> Option<Cow<'_, [u8]>> {
        self.txn?.captured(false, i)
    }
    fn response_captures(&self) -> usize {
        self.txn.map_or(0, |t| t.captures(true))
    }
    fn response_capture(&self, i: usize) -> Option<Cow<'_, [u8]>> {
        self.txn?.captured(true, i)
    }
    fn uri(&self) -> Option<&[u8]> {
        Some(self.target.as_bytes())
    }
    fn http_version(&self) -> Option<&[u8]> {
        // The aliases print "HTTP/" themselves.
        let v = self.version.strip_prefix("HTTP/").unwrap_or(self.version);
        (!v.is_empty()).then_some(v.as_bytes())
    }
}

/// What `%[...]` sees in an access-log line: the connection, the request line, the captures, the
/// stick tables and the variables. The headers are gone by then: a capture or a variable keeps them.
struct LogCtx<'a>(&'a AccessInfo<'a>);

impl uniproxy_acl::ctx::Ctx for LogCtx<'_> {
    fn src(&self) -> Option<SocketAddr> {
        self.0.conn.peer.inet()
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.0.conn.local?.inet()
    }
    fn ssl_fc(&self) -> bool {
        self.0.conn.tls.is_some()
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.0.conn.sni()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.0.conn.alpn()
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        self.0.conn.client_cert()
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        self.0.conn.own_cert()
    }
    fn tls_session(&self) -> Option<uniproxy_acl::ctx::TlsSession> {
        self.0.conn.session()
    }
    fn front_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        Some((self.0.conn.peer.inet()?, self.0.conn.local?.inet()?))
    }
    fn front_conn(&self) -> Option<uniproxy_acl::ctx::FrontConn> {
        Some(self.0.conn.front(self.0.speaks))
    }
    fn backend_conn(&self) -> Option<uniproxy_acl::ctx::BackConn> {
        self.0.ex.back.as_ref().map(|b| b.conn)
    }
    fn backend_alpn(&self) -> Option<&[u8]> {
        self.0.ex.back.as_ref()?.alpn.as_deref()
    }
    fn timers(&self) -> Option<Timers> {
        Some(self.0.timers)
    }
    fn request_number(&self) -> Option<u64> {
        Some(self.0.came.number)
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.0.place.counter(name, arg)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        self.0
            .conn
            .fact(which)
            .or_else(|| self.0.ex.back.as_ref().and_then(|b| b.fact(which)))
            .or_else(|| Known { place: self.0.place, came: self.0.came, txn: self.0.txn, ex: Some(self.0.ex), announced: self.0.conn.announced }.fact(which))
    }
    fn unique_id(&self) -> Option<&[u8]> {
        self.0.txn?.id()
    }
    fn trace_id(&self) -> Option<&[u8]> {
        Some(self.0.txn?.trace.as_ref()?.trace_hex())
    }
    fn span_id(&self) -> Option<&[u8]> {
        Some(self.0.txn?.trace.as_ref()?.span_hex())
    }
    fn capture_req(&self, i: usize) -> Option<Cow<'_, [u8]>> {
        self.0.txn?.captured(false, i)
    }
    fn capture_res(&self, i: usize) -> Option<Cow<'_, [u8]>> {
        self.0.txn?.captured(true, i)
    }
    fn http_version(&self) -> Option<&[u8]> {
        uniproxy_rules::logfmt::LogInfo::http_version(self.0)
    }
    fn method(&self) -> Option<&[u8]> {
        Some(self.0.method.as_bytes())
    }
    fn url(&self) -> Option<&[u8]> {
        Some(self.0.target.as_bytes())
    }
    fn status(&self) -> Option<u16> {
        Some(self.0.ex.status)
    }
    fn stick_tables(&self) -> Option<&dyn uniproxy_acl::ctx::StickTables> {
        self.0.txn.map(|t| &t.stick as &dyn uniproxy_acl::ctx::StickTables)
    }
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        self.0.txn?.var(name)
    }
}
