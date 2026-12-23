//! What is written down about a finished request: statistics and the access log.

use std::net::SocketAddr;
use std::time::Instant;

use uniproxy_log::{Level, LogHandle, is_anomaly};
use uniproxy_route::SiteId;
use uniproxy_rt as rt;
use uniproxy_rules::LogLevel;

use crate::client_conn::ClientConn;
use crate::ctx::ConnInfo;
use crate::exchange::Exchange;
use crate::serve::live_connections;
use crate::service::Worker;
use crate::txn::Txn;

/// The request line for the access log; copied only when logging is on.
pub(crate) struct LogLine {
    pub method: String,
    pub target: String,
    pub version: String,
}

impl LogLine {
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
    ex: &Exchange,
    txn: Option<&Txn>,
    started: Instant,
) {
    let Reached { site, route } = reached;
    record_stats(w, conn, route, ex, started);
    if let Some(t) = txn {
        t.stick.answered(ex.status);
        t.stick.count_bytes(ex.bytes_in, ex.bytes_out);
    }
    if let (Some(log), Some(line)) = (&w.log, line)
        && let Some(level) = level(w, site, ex, txn)
    {
        write_log(w, log, level, conn, route, line, ex, txn, started);
    }
    if let Some(t) = txn {
        t.stick.release();
    }
}

/// The level of the line; `None`: there is none, because a rule says so (`set-log-level silent`),
/// or because nothing went wrong and the site wants to hear of nothing else (`dontlog_normal`).
fn level(w: &Worker, site: Option<SiteId>, ex: &Exchange, txn: Option<&Txn>) -> Option<Level> {
    let anomaly = ex.status >= 500 || is_anomaly(ex.term, ex.retries);
    if !anomaly && site.is_some_and(|s| w.svc.site_ext[s.index()].options.dontlog_normal) {
        return None;
    }
    LogLevel::of_line(txn.and_then(Txn::log_level), anomaly, w.svc.separate_errors)
}

fn record_stats(w: &Worker, conn: &ClientConn, route: Option<usize>, ex: &Exchange, started: Instant) {
    let now_ms = w.svc.stats.now_ms();
    let fe = w.stats.frontend(w.frontend(conn));
    fe.request(now_ms);
    fe.response(ex.status);
    fe.bytes_in(ex.bytes_in);
    fe.bytes_out(ex.bytes_out);
    match ex.status {
        429 => fe.denied(),
        400..=499 if ex.term == "PR" => fe.error(),
        _ => {}
    }
    let Some(r) = route else { return };
    let total = rt::now().saturating_duration_since(started);
    let apply = |c: uniproxy_stats::BackendCounters<'_>| {
        c.request(now_ms);
        c.bytes_in(ex.bytes_in);
        c.bytes_out(ex.bytes_out);
        if ex.status != 0 {
            c.response(ex.status);
        }
        for _ in 0..ex.retries {
            c.retry();
        }
        match ex.term {
            "SC" => c.connect_error(),
            "SH" | "SD" | "sH" | "sD" => c.response_error(),
            _ => {}
        }
        if let Some(d) = ex.connect {
            c.connect_time(d);
        }
        if let Some(d) = ex.ttfb {
            c.response_time(d);
        }
        c.total_time(total);
    };
    apply(w.stats.backend(w.svc.ids.backends[r]));
    if let Some(i) = ex.server_index {
        apply(w.stats.server(w.svc.ids.servers[r][i]));
    }
}

#[allow(clippy::too_many_arguments)]
fn write_log(
    w: &Worker,
    log: &LogHandle,
    level: Level,
    conn: &ClientConn,
    route: Option<usize>,
    line: &LogLine,
    ex: &Exchange,
    txn: Option<&Txn>,
    started: Instant,
) {
    let (peer, tls) = (conn.peer, conn.tls.is_some());
    let backend = route.map_or("-", |r| w.svc.route_names[r].as_str());
    let (method, target, version) = (line.method.as_str(), line.target.as_str(), line.version.as_str());
    if let Some(fmt) = &w.svc.log_fmt {
        let total = rt::now().saturating_duration_since(started);
        let info = AccessInfo {
            w,
            backend,
            server: ex.server.map(|s| s.to_string()),
            method,
            target,
            version,
            ex,
            txn,
            conn: conn.info(),
            accept: std::time::SystemTime::now() - total,
            total_ms: total.as_millis() as i64,
        };
        LOG_SCRATCH.with(|cell| {
            let (out, scratch) = &mut *cell.borrow_mut();
            out.clear();
            fmt.render_log(&LogCtx(&info), &info, scratch, out);
            log.log_at(level, |lb| lb.push_logline(out));
        });
        return;
    }
    let rec = uniproxy_log::AccessRecord {
        ts: std::time::SystemTime::now(),
        client: peer,
        frontend: if tls { "https" } else { "http" },
        backend,
        server: ex.server,
        request: Some(uniproxy_log::Request { method, path: target, status: ex.status }),
        bytes_in: ex.bytes_in,
        bytes_out: ex.bytes_out,
        duration: rt::now().saturating_duration_since(started),
        termination: ex.term,
    };
    match w.svc.log_format {
        uniproxy_config::model::LogFormat::Json => log.log_at(level, |lb| uniproxy_log::format_json(&rec, lb)),
        uniproxy_config::model::LogFormat::Default | uniproxy_config::model::LogFormat::Haproxy(_) => {
            log.log_at(level, |lb| uniproxy_log::format_default(&rec, lb))
        }
    }
}

thread_local! {
    /// The line and sample scratch of the log-format access log, reused per thread.
    static LOG_SCRATCH: std::cell::RefCell<(Vec<u8>, uniproxy_acl::conv::Scratch)> =
        std::cell::RefCell::new((Vec::with_capacity(512), uniproxy_acl::conv::Scratch::default()));
}

/// What the HAProxy log-format aliases see of one exchange.
struct AccessInfo<'a> {
    w: &'a Worker,
    backend: &'a str,
    server: Option<String>,
    method: &'a str,
    target: &'a str,
    version: &'a str,
    ex: &'a Exchange,
    txn: Option<&'a Txn>,
    conn: ConnInfo<'a>,
    accept: std::time::SystemTime,
    total_ms: i64,
}

/// `%Td`: the total time less the parts before the data (Tq, Tw, Tc and Tr), `None` when one
/// of them is unknown.
fn data_time(total: i64, tq: Option<i64>, queue: Option<i64>, connect: Option<i64>, response: Option<i64>) -> Option<i64> {
    Some(total - (tq? + queue? + connect? + response?))
}

impl uniproxy_rules::logfmt::LogInfo for AccessInfo<'_> {
    fn accept_date(&self) -> Option<uniproxy_rules::logfmt::LogTime> {
        let d = self.accept.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(uniproxy_rules::logfmt::LogTime { secs: d.as_secs() as i64, millis: d.subsec_millis() })
    }
    fn request_date(&self) -> Option<uniproxy_rules::logfmt::LogTime> {
        self.accept_date()
    }
    fn local_utc_offset(&self) -> i32 {
        uniproxy_io::utc_offset_secs(self.accept_date().map_or(0, |d| d.secs))
    }
    fn t_handshake(&self) -> Option<i64> {
        Some(0)
    }
    fn t_idle(&self) -> Option<i64> {
        Some(0)
    }
    fn t_request(&self) -> Option<i64> {
        Some(0)
    }
    fn t_queue(&self) -> Option<i64> {
        self.ex.server.map(|_| 0)
    }
    fn t_connect(&self) -> Option<i64> {
        match (self.ex.server, self.ex.connect) {
            (Some(_), Some(c)) => Some(c.as_millis() as i64),
            (Some(_), None) => Some(0), // reused connection
            (None, _) => None,
        }
    }
    fn t_response(&self) -> Option<i64> {
        self.ex.ttfb.map(|d| d.as_millis() as i64)
    }
    fn t_active(&self) -> Option<i64> {
        Some(self.total_ms)
    }
    fn t_total(&self) -> Option<i64> {
        Some(self.total_ms)
    }
    fn t_user(&self) -> Option<i64> {
        Some(self.total_ms)
    }
    // Th, Ti and TR are not measured: they are all zero, so Tq is zero too.
    fn t_tq(&self) -> Option<i64> {
        Some(0)
    }
    fn t_data(&self) -> Option<i64> {
        data_time(self.total_ms, self.t_tq(), self.t_queue(), self.t_connect(), self.t_response())
    }
    fn log_origin(&self) -> Option<&str> {
        Some("txn_close")
    }
    fn ssl_cipher(&self) -> Option<&[u8]> {
        self.conn.session?.cipher.map(str::as_bytes)
    }
    fn ssl_version(&self) -> Option<&[u8]> {
        self.conn.session.map(|s| s.protocol.as_bytes())
    }
    fn hostname(&self) -> Option<&[u8]> {
        uniproxy_io::hostname().map(str::as_bytes)
    }
    fn status(&self) -> Option<u32> {
        (self.ex.status != 0).then_some(u32::from(self.ex.status))
    }
    fn bytes_read(&self) -> Option<u64> {
        Some(self.ex.bytes_out)
    }
    fn bytes_uploaded(&self) -> Option<u64> {
        Some(self.ex.bytes_in)
    }
    fn frontend_name(&self) -> Option<&[u8]> {
        Some(if self.conn.tls.is_some() { b"https" } else { b"http" })
    }
    fn frontend_ssl(&self) -> bool {
        self.conn.tls.is_some()
    }
    fn backend_name(&self) -> Option<&[u8]> {
        Some(self.backend.as_bytes())
    }
    fn server_name(&self) -> Option<&[u8]> {
        self.server.as_deref().map(str::as_bytes)
    }
    fn term_state(&self) -> Option<[u8; 2]> {
        let t = self.ex.term.as_bytes();
        (t.len() == 2).then(|| [t[0], t[1]])
    }
    fn actconn(&self) -> Option<u64> {
        Some((live_connections() + uniproxy_core::tcp::live_connections()) as u64)
    }
    fn feconn(&self) -> Option<u64> {
        Some(live_connections() as u64)
    }
    fn retries(&self) -> Option<u32> {
        Some(self.ex.retries)
    }
    fn pid(&self) -> Option<u32> {
        Some(std::process::id())
    }
    fn thread_id(&self) -> Option<u32> {
        Some(self.w.thread_index as u32)
    }
    fn client_addr(&self) -> Option<SocketAddr> {
        Some(self.conn.peer)
    }
    fn frontend_addr(&self) -> Option<SocketAddr> {
        self.conn.local
    }
    fn server_addr(&self) -> Option<SocketAddr> {
        self.ex.server
    }
    fn method(&self) -> Option<&[u8]> {
        Some(self.method.as_bytes())
    }
    fn unique_id(&self) -> Option<&[u8]> {
        self.ex.unique_id.as_deref()
    }
    fn request_captures(&self) -> usize {
        self.ex.req_captures.len()
    }
    fn request_capture(&self, i: usize) -> Option<&[u8]> {
        self.ex.req_captures.get(i)?.as_deref()
    }
    fn response_captures(&self) -> usize {
        self.ex.resp_captures.len()
    }
    fn response_capture(&self, i: usize) -> Option<&[u8]> {
        self.ex.resp_captures.get(i)?.as_deref()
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
        Some(self.0.conn.peer)
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.0.conn.local
    }
    fn ssl_fc(&self) -> bool {
        self.0.conn.tls.is_some()
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.0.conn.sni()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.0.conn.alpn
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        self.0.conn.client_cert
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        self.0.conn.own_cert
    }
    fn tls_session(&self) -> Option<uniproxy_acl::ctx::TlsSession> {
        self.0.conn.session
    }
    fn front_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        Some((self.0.conn.peer, self.0.conn.local?))
    }
    fn front_conn(&self) -> Option<uniproxy_acl::ctx::FrontConn> {
        Some(self.0.conn.front(self.0.version.starts_with("HTTP/2")))
    }
    fn unique_id(&self) -> Option<&[u8]> {
        self.0.ex.unique_id.as_deref()
    }
    fn capture_req(&self, i: usize) -> Option<&[u8]> {
        self.0.ex.req_captures.get(i)?.as_deref()
    }
    fn capture_res(&self, i: usize) -> Option<&[u8]> {
        self.0.ex.resp_captures.get(i)?.as_deref()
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
    fn var(&self, name: &str) -> Option<uniproxy_acl::sample::Sample<'_>> {
        self.0.txn?.var(name)
    }
}

#[cfg(test)]
mod tests {
    use super::data_time;

    #[test]
    fn data_time_is_total_less_the_parts_before_it() {
        // Tt 100, Tq 0, Tw 0, Tc 10, Tr 30: Td = 60.
        assert_eq!(data_time(100, Some(0), Some(0), Some(10), Some(30)), Some(60));
        // Without a response there is no data time (the line prints -1).
        assert_eq!(data_time(100, Some(0), Some(0), Some(10), None), None);
        assert_eq!(data_time(100, Some(0), Some(0), None, Some(30)), None);
    }
}
