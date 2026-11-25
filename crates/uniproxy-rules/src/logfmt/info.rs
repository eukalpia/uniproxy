//! What a log line can say about a connection and its request.
//!
//! The HTTP and TCP layers implement [`LogInfo`]. Every method defaults to "unknown", so an
//! implementation fills in what it has. An unknown value prints `-`, an unknown timer prints
//! `-1`, as HAProxy does (configuration.txt 8.2.6 and log.c).
//!
//! Timers are the values the aliases print, in milliseconds: the implementation computes them
//! from its own clock marks as the timer section 8.4 describes (for example `TR` is the request
//! time minus `Ti` and `Th`).

use std::net::SocketAddr;

use uniproxy_acl::ctx::Ctx;

/// A Unix time with its millisecond part (`0..=999`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogTime {
    pub secs: i64,
    pub millis: u32,
}

/// Connection, request and timing values for the log-format aliases.
#[allow(unused_variables)]
pub trait LogInfo {
    // ---- dates

    /// Accept date of the connection (`%t`, `%T`, `%Tl`, `%Ts`, `%ms`).
    fn accept_date(&self) -> Option<LogTime> {
        None
    }
    /// Date of the first byte of the request (`%tr`, `%trg`, `%trl`).
    fn request_date(&self) -> Option<LogTime> {
        None
    }
    /// Offset of local time from UTC in seconds, for `%t`, `%Tl`, `%tr`, `%trl`. Zero when the
    /// implementation has no timezone.
    fn local_utc_offset(&self) -> i32 {
        0
    }

    // ---- timers, milliseconds (section 8.4)

    /// `Th`: connection handshake (SSL, PROXY protocol).
    fn t_handshake(&self) -> Option<i64> {
        None
    }
    /// `Ti`: idle time before the request.
    fn t_idle(&self) -> Option<i64> {
        None
    }
    /// `TR`: time to receive the full request from its first byte.
    fn t_request(&self) -> Option<i64> {
        None
    }
    /// `Tw`: time in the queues.
    fn t_queue(&self) -> Option<i64> {
        None
    }
    /// `Tc`: time to connect to the server, retries included.
    fn t_connect(&self) -> Option<i64> {
        None
    }
    /// `Tr`: time for the server to send the response headers.
    fn t_response(&self) -> Option<i64> {
        None
    }
    /// `Ta`: active time of the request, from its first byte to the last response byte.
    fn t_active(&self) -> Option<i64> {
        None
    }
    /// `Td`: data time, `Tt - (Tq + Tw + Tc + Tr)`.
    fn t_data(&self) -> Option<i64> {
        None
    }
    /// `Tt`: accept to last close.
    fn t_total(&self) -> Option<i64> {
        None
    }
    /// `Tu`: total time seen by the user, `Tt - Ti`.
    fn t_user(&self) -> Option<i64> {
        None
    }
    /// `Tq`: `Th + Ti + TR`.
    fn t_tq(&self) -> Option<i64> {
        None
    }
    /// True when the line is written before the stream ends (`option logasap`): the timers
    /// `Ta`, `Tt`, `Tu` and the byte count `B` then get a `+` prefix.
    fn partial(&self) -> bool {
        false
    }

    // ---- status and bytes

    /// `ST`: HTTP status code.
    fn status(&self) -> Option<u32> {
        None
    }
    /// `B`: bytes sent to the client.
    fn bytes_read(&self) -> Option<u64> {
        None
    }
    /// `U`: bytes received from the client.
    fn bytes_uploaded(&self) -> Option<u64> {
        None
    }

    // ---- names

    /// `f`: frontend name.
    fn frontend_name(&self) -> Option<&[u8]> {
        None
    }
    /// `ft`: true when the frontend transport is SSL, which appends `~`.
    fn frontend_ssl(&self) -> bool {
        false
    }
    /// `b`: backend name.
    fn backend_name(&self) -> Option<&[u8]> {
        None
    }
    /// `s`: server name, `<NOSRV>` when the request never reached a server.
    fn server_name(&self) -> Option<&[u8]> {
        None
    }
    /// `OG`: where the line was written (`txn_close`, `sess_error`, ...).
    fn log_origin(&self) -> Option<&str> {
        Some("unspec")
    }

    // ---- termination state (section 8.5)

    /// `ts`: the two termination characters, the first event and the stream state.
    fn term_state(&self) -> Option<[u8; 2]> {
        None
    }
    /// The cookie characters of `tsc`: the persistence cookie the client sent, and the one the
    /// server set. `--` when the proxy does no cookie persistence.
    fn term_cookie(&self) -> Option<[u8; 2]> {
        None
    }

    // ---- counters

    /// `ac`: connections open in the process.
    fn actconn(&self) -> Option<u64> {
        None
    }
    /// `fc`: connections open on the frontend.
    fn feconn(&self) -> Option<u64> {
        None
    }
    /// `bc`: connections open on the backend, queued ones included.
    fn beconn(&self) -> Option<u64> {
        None
    }
    /// `sc`: connections open on the server.
    fn srv_conn(&self) -> Option<u64> {
        None
    }
    /// `sq`: requests ahead of this one in the server queue.
    fn srv_queue(&self) -> Option<u64> {
        None
    }
    /// `bq`: requests ahead of this one in the backend queue.
    fn backend_queue(&self) -> Option<u64> {
        None
    }
    /// `rc`: connection retries.
    fn retries(&self) -> Option<u32> {
        None
    }
    /// True when the connection was redispatched: `rc` then gets a `+` prefix.
    fn redispatched(&self) -> bool {
        false
    }
    /// `rt`: request counter of the process (HTTP request or TCP session).
    fn request_counter(&self) -> Option<u64> {
        None
    }
    /// `lc`: log counter of the frontend.
    fn log_counter(&self) -> Option<u64> {
        None
    }
    /// `pid`: process id.
    fn pid(&self) -> Option<u32> {
        None
    }
    /// Thread that wrote the line. The configuration.txt of this version has no alias for it;
    /// it is kept for the implementations that need it.
    fn thread_id(&self) -> Option<u32> {
        None
    }

    // ---- addresses

    /// `ci`, `cp`: client address.
    fn client_addr(&self) -> Option<SocketAddr> {
        None
    }
    /// `fi`, `fp`: address the frontend accepted the connection on.
    fn frontend_addr(&self) -> Option<SocketAddr> {
        None
    }
    /// `bi`, `bp`: source address of the connection to the server.
    fn backend_addr(&self) -> Option<SocketAddr> {
        None
    }
    /// `si`, `sp`: address of the server.
    fn server_addr(&self) -> Option<SocketAddr> {
        None
    }

    // ---- cookies and captures

    /// `CC`: captured request cookie.
    fn request_cookie(&self) -> Option<&[u8]> {
        None
    }
    /// `CS`: captured response cookie.
    fn response_cookie(&self) -> Option<&[u8]> {
        None
    }
    /// Number of request header captures the frontend configures. Zero prints nothing for
    /// `hr` and `hrl`, as with no capture at all.
    fn request_captures(&self) -> usize {
        0
    }
    /// Request header capture `i`, `None` when the header was absent.
    fn request_capture(&self, i: usize) -> Option<&[u8]> {
        None
    }
    /// Number of response header captures configured.
    fn response_captures(&self) -> usize {
        0
    }
    /// Response header capture `i`, `None` when the header was absent.
    fn response_capture(&self, i: usize) -> Option<&[u8]> {
        None
    }

    // ---- request line

    /// `HM`: method, such as `GET`.
    fn method(&self) -> Option<&[u8]> {
        None
    }
    /// `HU`: request target exactly as received.
    fn uri(&self) -> Option<&[u8]> {
        None
    }
    /// The version digits of `HV`, such as `1.1` (the line prints `HTTP/1.1`).
    fn http_version(&self) -> Option<&[u8]> {
        None
    }

    // ---- identifiers and TLS

    /// `ID`: unique id of the request.
    fn unique_id(&self) -> Option<&[u8]> {
        None
    }
    /// `H`: name of the host that wrote the line.
    fn hostname(&self) -> Option<&[u8]> {
        None
    }
    /// `sslv`: TLS protocol version of the frontend.
    fn ssl_version(&self) -> Option<&[u8]> {
        None
    }
    /// `sslc`: TLS cipher of the frontend.
    fn ssl_cipher(&self) -> Option<&[u8]> {
        None
    }

    // ---- connection error state (log-only sample fetches of 8.2.4 and 8.2.5)

    /// `%[fc_err]`: state of the frontend connection.
    fn fc_err(&self) -> Option<u64> {
        None
    }
    /// `%[ssl_fc_err]`: last error of the first SSL error stack on the frontend connection.
    fn ssl_fc_err(&self) -> Option<u64> {
        None
    }
    /// `%[ssl_c_err]`: client certificate verification status.
    fn ssl_c_err(&self) -> Option<u64> {
        None
    }
    /// `%[ssl_c_ca_err]`: client certificate chain verification status.
    fn ssl_c_ca_err(&self) -> Option<u64> {
        None
    }
    /// `%[ssl_fc_is_resumed]`: the TLS session was resumed.
    fn ssl_fc_is_resumed(&self) -> Option<bool> {
        None
    }
}

/// The view a rule field renders with. The request and connection aliases come from the
/// request context (as they always have for rule fields); every other value is unknown.
pub struct RuleInfo<'a>(pub &'a dyn Ctx);

impl LogInfo for RuleInfo<'_> {
    fn client_addr(&self) -> Option<SocketAddr> {
        self.0.src()
    }
    fn frontend_addr(&self) -> Option<SocketAddr> {
        self.0.dst()
    }
    fn method(&self) -> Option<&[u8]> {
        self.0.method()
    }
    fn uri(&self) -> Option<&[u8]> {
        self.0.url()
    }
    fn http_version(&self) -> Option<&[u8]> {
        self.0.http_version()
    }
    // `fc_err` and `ssl_fc_is_resumed` are log-only names in the log-format compiler, so a rule
    // template reads them here, not from the fetch table. Answer them from the same context.
    fn fc_err(&self) -> Option<u64> {
        self.0.front_conn().map(|_| 0)
    }
    fn ssl_fc_is_resumed(&self) -> Option<bool> {
        self.0.tls_session().map(|s| s.resumed)
    }
}
