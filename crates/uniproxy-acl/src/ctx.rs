//! What fetches can observe. Implemented by the HTTP/TCP layers.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::fact::Fact;
use crate::sample::Sample;
pub use crate::stick::{Change, Entry, Found, Item, StickRequest, StickTables};

/// Read-only view of the current connection and (for HTTP) request/response.
///
/// Every method has a default meaning "not available", so a TCP-only context implements
/// only the connection part. Byte slices borrow from the caller's buffers. Headers are
/// reached by index so implementors need no extra allocation.
pub trait Ctx {
    // --- Layer 4 (7.3.3) ---
    fn src(&self) -> Option<SocketAddr> {
        None
    }
    fn dst(&self) -> Option<SocketAddr> {
        None
    }
    /// Internal-state counters (`fe_conn`, `be_conn(name)`, `nbsrv(name)`, ...) by
    /// HAProxy's fetch name, with its optional argument.
    fn counter(&self, _name: &str, _arg: Option<&str>) -> Option<i64> {
        None
    }

    /// A name, a limit or a count of the request, its frontend or its backend.
    fn fact(&self, _which: Fact) -> Option<Sample<'_>> {
        None
    }

    // --- Layer 5 / TLS (7.3.4) ---
    fn ssl_fc(&self) -> bool {
        false
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        None
    }
    /// The client's certificate (DER), when it sent one and it was verified (mutual TLS).
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        None
    }
    /// The certificate the proxy presents on the front connection (DER), for `ssl_f_*`.
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        None
    }
    fn alpn(&self) -> Option<&[u8]> {
        None
    }
    /// The frontend connection's addresses as accepted (`fc_src`, `fc_dst`): `(client, listener)`.
    /// Unlike [`Ctx::src`] and [`Ctx::dst`], these are not changed by `set-src` / `set-dst`.
    fn front_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        None
    }
    /// The frontend connection's HTTP version and PROXY/stream facts (`fc_http_major`, ...).
    fn front_conn(&self) -> Option<FrontConn> {
        None
    }
    /// The number of the request: no other request of this process has it (`txn.id32`, `%rt`).
    fn request_number(&self) -> Option<u64> {
        None
    }
    /// The times of the request so far (`req.timer.hdr`, `fc.timer.total`, ...).
    fn timers(&self) -> Option<Timers> {
        None
    }
    /// The frontend TLS session (`ssl_fc_protocol`, `ssl_fc_cipher`, ...). `None` on plain
    /// connections.
    fn tls_session(&self) -> Option<TlsSession> {
        None
    }
    /// The backend connection of the response being decided (`bc_*`, `srv_*`, `ssl_bc_*`).
    /// `None` before a backend has answered.
    fn backend_conn(&self) -> Option<BackConn> {
        None
    }
    /// The ALPN protocol the backend selected, when the backend connection is TLS.
    fn backend_alpn(&self) -> Option<&[u8]> {
        None
    }

    // --- Layer 7 request (7.3.6) ---
    fn method(&self) -> Option<&[u8]> {
        None
    }
    /// Request target exactly as received (`url`).
    fn url(&self) -> Option<&[u8]> {
        None
    }
    /// `HTTP/1.1` → `1.1` (`req.ver`).
    fn http_version(&self) -> Option<&[u8]> {
        None
    }
    /// Number of request header fields.
    fn req_header_count(&self) -> usize {
        0
    }
    /// Request header field `i` (raw name, raw value), in received order.
    fn req_header(&self, _i: usize) -> Option<(&[u8], &[u8])> {
        None
    }
    /// Request body bytes buffered so far, if any (`req.body`).
    fn req_body(&self) -> Option<&[u8]> {
        None
    }

    // --- Ids and captures (`unique-id`, `capture.req.hdr(n)`, `capture.res.hdr(n)`) ---
    /// The request's unique id, from `unique-id-format` (`unique-id`).
    fn unique_id(&self) -> Option<&[u8]> {
        None
    }
    /// The id of the request's trace in hex (`trace_id`), and of its span (`span_id`), when the
    /// request is traced.
    fn trace_id(&self) -> Option<&[u8]> {
        None
    }
    fn span_id(&self) -> Option<&[u8]> {
        None
    }
    /// Captured request header slot `idx`, numbered as configured (`capture.req.hdr(idx)`).
    fn capture_req(&self, _idx: usize) -> Option<Cow<'_, [u8]>> {
        None
    }
    /// Captured response header slot `idx` (`capture.res.hdr(idx)`).
    fn capture_res(&self, _idx: usize) -> Option<Cow<'_, [u8]>> {
        None
    }

    // --- Layer 7 response (`res.*`) ---
    /// Response body bytes that are here so far, if any (`res.body`).
    fn res_body(&self) -> Option<&[u8]> {
        None
    }
    fn status(&self) -> Option<u16> {
        None
    }
    fn res_header_count(&self) -> usize {
        0
    }
    fn res_header(&self, _i: usize) -> Option<(&[u8], &[u8])> {
        None
    }
    /// Whether the rule that asks is an http-response rule. `hdr` then reads the response headers,
    /// as HAProxy does by the direction of the sample.
    fn in_response(&self) -> bool {
        false
    }

    // --- Raw buffers (layer 5/6, 7.3.5): TCP content and response inspection ---
    /// The request bytes buffered so far (`req.payload`, `req.ssl_sni`, ...). `None` when the
    /// context has no raw buffer, as for HTTP rules.
    fn req_payload(&self) -> Option<&[u8]> {
        None
    }
    /// The response bytes buffered so far (`res.payload`, `res.len`).
    fn res_payload(&self) -> Option<&[u8]> {
        None
    }
    /// Whether the buffered bytes may still grow. While this is true, a buffer fetch that finds
    /// too few bytes is not a definitive absence: the condition is a miss and waits (HAProxy's
    /// `SMP_F_MAY_CHANGE` with no `SMP_OPT_FINAL`). Once it is false, the bytes are final.
    fn payload_may_change(&self) -> bool {
        false
    }

    // --- Variables (`var(txn.x)`) ---
    fn var(&self, _scope_and_name: &str) -> Option<Sample<'_>> {
        None
    }

    // --- SPOE stream state ---
    /// Whether SPOE engine `engine` has been disabled for the rest of this stream after an error
    /// (when `continue_on_error` is false).
    fn spoe_disabled(&self, _engine: &str) -> bool {
        false
    }
    /// Cumulative SPOE processing time in milliseconds recorded so far for `engine`.
    fn spoe_total_ms(&self, _engine: &str) -> u64 {
        0
    }
    /// Whether an HTTP `on-client-session` event for `engine` has already run on this connection.
    fn spoe_session_done(&self, _engine: &str) -> bool {
        false
    }

    // --- Stick tables (11.1) ---
    /// The stick tables of the request. `None` when the context has none, so that every
    /// stick fetch and converter fails.
    fn stick_tables(&self) -> Option<&dyn StickTables> {
        None
    }

    // --- Userlists (3.4) ---
    /// `http_auth(<userlist>)`: the user whose Basic credentials are valid in that userlist.
    fn http_auth(&self, _userlist: &str) -> Option<&str> {
        None
    }
    /// Whether a fetch has asked for what is not known yet (`http_auth`, while the password is
    /// being checked) and got a "no" for the time being. Whatever follows from it may be wrong:
    /// the rules stop there, and that rule runs again when the answer is here.
    fn undecided(&self) -> bool {
        false
    }
    /// Calls `f` with every group of the user `http_auth` authenticated, until `f` returns true.
    fn http_auth_groups(&self, _userlist: &str, _f: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        false
    }

    // --- What converters do besides their results (see `conv::Effect`). The context of a rule
    // does it; the others are never asked, as such a converter is refused outside of rules.

    /// `set-var` and `unset-var`: whatever is evaluated next sees the variable changed.
    fn write_var(&self, _name: &str, _value: Option<Sample<'static>>) {}
    /// Whether the variable has been set before, though it may be unset since.
    fn var_existed(&self, name: &str) -> bool {
        self.var(name).is_some()
    }
    /// `capture-req` and `capture-res`: `text` goes into the slot.
    fn write_capture(&self, _response: bool, _id: usize, _text: Vec<u8>) {}
    /// `debug`: a line of the log, the prefix and the sample, which the converter has cut.
    fn debug_event(&self, _prefix: &str, _sample: &[u8]) {}
}

/// A TLS session as HAProxy's `ssl_fc_*` and `ssl_bc_*` fetches report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsSession {
    /// The protocol version in OpenSSL's spelling: `TLSv1.3` or `TLSv1.2`.
    pub protocol: &'static str,
    /// The cipher suite in OpenSSL's spelling (`TLS_AES_256_GCM_SHA384`), when it has one.
    pub cipher: Option<&'static str>,
    /// Symmetric key size in bits of `cipher`.
    pub key_bits: Option<u16>,
    /// The session was resumed from a session cache or a ticket.
    pub resumed: bool,
    /// The key exchange curve as rustls names it (`X25519`, `P-256`); a resumed session has none.
    pub curve: Option<&'static str>,
    /// What is wrong with the certificate of the client.
    pub faults: CertFaults,
}

/// The errors of a client certificate that the operator lets pass, by the numbers of OpenSSL
/// (`X509_V_ERR_*`). All of them are 0 for a good one, and without one: any other keeps the client out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CertFaults {
    /// `ssl_c_err`: the first error of the client's own certificate.
    pub leaf: u8,
    /// `ssl_c_ca_err` and `ssl_c_ca_err_depth`: the first one of a CA above it.
    pub ca: u8,
    pub ca_depth: u8,
    /// `ssl_c_verify`: the last error that was found.
    pub last: u8,
}

/// The frontend connection of a request (`fc_http_major`, `fc_rcvd_proxy`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrontConn {
    /// `1` for HTTP/1.x, `2` for HTTP/2 (on-wire version).
    pub http_major: u8,
    /// Whether the client sent a PROXY protocol header on this connection.
    pub received_proxy: bool,
    /// `fc_settings_streams_limit`, when it is known. `None` when the limit was negotiated
    /// with the client and is not kept for the rules.
    pub streams_limit: Option<i64>,
}

/// How long the stages of a request or a connection took, in milliseconds (configuration.txt
/// 8.4). `None`: it has not got there.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timers {
    /// When the connection was accepted, or the request before this one was over (Unix time).
    pub accepted: Duration,
    /// `Th`: the handshakes, before the first request.
    pub handshake: Option<i64>,
    /// `Ti`: then nothing came for so long.
    pub idle: Option<i64>,
    /// `TR`: from the first byte of the request to the end of its head.
    pub header: Option<i64>,
    /// `Tw`: in the queues.
    pub queue: Option<i64>,
    /// `Tc`: until there was a connection to the server.
    pub connect: Option<i64>,
    /// `Tr`: until the head of the answer was there.
    pub response: Option<i64>,
    /// `Td`: since then.
    pub data: Option<i64>,
    /// `Ta`: since the first byte of the request.
    pub active: Option<i64>,
    /// `Tt`: everything.
    pub total: Option<i64>,
}

impl Timers {
    /// `Tq`: everything before the end of the request's head.
    pub fn request(&self) -> Option<i64> {
        Some(self.handshake? + self.idle? + self.header?)
    }

    /// `Tu`: everything but the idle time.
    pub fn user(&self) -> Option<i64> {
        Some(self.total? - self.idle.unwrap_or(0))
    }

    /// When the first byte of the request came (Unix time).
    pub fn requested(&self) -> Duration {
        let before = self.idle.map_or(0, |idle| self.handshake.unwrap_or(0) + idle);
        self.accepted + Duration::from_millis(before.max(0) as u64)
    }
}

/// The backend connection that answered the current response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackConn {
    /// The address of the server (`bc_dst`, `bc_dst_port`); a unix socket has none.
    pub server_addr: Option<SocketAddr>,
    /// The local address the connection was made from (`bc_src`), when the socket has one.
    pub local_addr: Option<SocketAddr>,
    /// `srv_id`: the server's 1-based position in its pool.
    pub server_id: i64,
    /// `srv_is_up`.
    pub up: bool,
    /// `srv_iweight`: the weight from the configuration.
    pub initial_weight: u16,
    /// `srv_weight`: the current weight.
    pub weight: u16,
    /// `bc_reused`: the connection came from the idle pool.
    pub reused: bool,
    /// Over HTTP/2: how many streams the connection may have. `None`: it is HTTP/1.
    pub http2_streams: Option<u32>,
    /// The backend TLS session, when the connection is TLS (`ssl_bc`).
    pub tls: Option<TlsSession>,
}

/// A plain struct implementing [`Ctx`], for tests and tools.
#[derive(Debug, Default, Clone)]
pub struct TestCtx {
    pub src: Option<SocketAddr>,
    pub dst: Option<SocketAddr>,
    pub ssl: bool,
    /// The verified client certificate (DER), see [`Ctx::ssl_client_cert`].
    pub client_cert: Option<Vec<u8>>,
    /// The certificate the proxy presents (DER), see [`Ctx::ssl_front_cert`].
    pub front_cert: Option<Vec<u8>>,
    pub sni: Option<Vec<u8>>,
    pub alpn: Option<Vec<u8>>,
    pub method: Option<Vec<u8>>,
    pub url: Option<Vec<u8>>,
    pub version: Option<Vec<u8>>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Option<Vec<u8>>,
    pub status: Option<u16>,
    pub res_headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Whether the rule that asks is an http-response rule, see [`Ctx::in_response`].
    pub response: bool,
    pub counters: Vec<(String, Option<String>, i64)>,
    pub facts: Vec<(Fact, Sample<'static>)>,
    pub vars: Vec<(String, Sample<'static>)>,
    /// Bytes buffered from the client, for layer 6 fetches. `None` means no buffer.
    pub req_payload: Option<Vec<u8>>,
    /// Bytes buffered from the server.
    pub res_payload: Option<Vec<u8>>,
    /// Stick tables for the stick fetches and converters. See [`Ctx::stick_tables`].
    pub stick: Option<StickHandle>,
    /// See [`Ctx::payload_may_change`].
    pub may_change: bool,
    /// See [`Ctx::front_addrs`].
    pub accepted: Option<(SocketAddr, SocketAddr)>,
    /// See [`Ctx::front_conn`].
    pub front: Option<FrontConn>,
    /// See [`Ctx::timers`].
    pub timers: Option<Timers>,
    /// See [`Ctx::request_number`].
    pub number: Option<u64>,
    /// See [`Ctx::tls_session`].
    pub tls_session: Option<TlsSession>,
    /// See [`Ctx::backend_conn`].
    pub backend: Option<BackConn>,
    /// See [`Ctx::backend_alpn`].
    pub backend_alpn: Option<Vec<u8>>,
    /// The lines that `debug` converters wrote, as `prefix: sample`.
    pub events: std::cell::RefCell<Vec<String>>,
    /// What `set-var` and `unset-var` converters wrote. [`Ctx::var`] does not show it.
    pub var_writes: std::cell::RefCell<Vec<(String, Option<Sample<'static>>)>>,
    /// What `capture-req` and `capture-res` converters wrote: (response?, slot, text).
    pub capture_writes: std::cell::RefCell<Vec<(bool, usize, Vec<u8>)>>,
}

impl TestCtx {
    /// A GET request for `url` from 192.0.2.1:40000 to 198.51.100.1:80.
    pub fn get(url: &str) -> TestCtx {
        let (src, dst) = ("192.0.2.1:40000".parse().expect("addr"), "198.51.100.1:80".parse().expect("addr"));
        TestCtx {
            src: Some(src),
            dst: Some(dst),
            accepted: Some((src, dst)),
            method: Some(b"GET".to_vec()),
            url: Some(url.as_bytes().to_vec()),
            version: Some(b"1.1".to_vec()),
            ..TestCtx::default()
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> TestCtx {
        self.headers.push((name.as_bytes().to_vec(), value.as_bytes().to_vec()));
        self
    }
}

/// A shared set of stick tables, for [`TestCtx`].
#[derive(Clone)]
pub struct StickHandle(pub Arc<dyn StickTables + Send + Sync>);

impl std::fmt::Debug for StickHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StickHandle")
    }
}

impl Ctx for TestCtx {
    fn stick_tables(&self) -> Option<&dyn StickTables> {
        self.stick.as_ref().map(|s| &*s.0 as &dyn StickTables)
    }
    fn src(&self) -> Option<SocketAddr> {
        self.src
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.dst
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.counters.iter().find(|(n, a, _)| n == name && a.as_deref() == arg).map(|c| c.2)
    }
    fn fact(&self, which: Fact) -> Option<Sample<'_>> {
        // Bytes are lent from the stored sample, as the real contexts lend theirs.
        let (_, v) = self.facts.iter().find(|(f, _)| *f == which)?;
        Some(match v {
            Sample::Bool(b) => Sample::Bool(*b),
            Sample::Int(i) => Sample::Int(*i),
            Sample::Ip(a) => Sample::Ip(*a),
            Sample::Str(c) => Sample::Str(Cow::Borrowed(c.as_ref())),
            Sample::Bin(c) => Sample::Bin(Cow::Borrowed(c.as_ref())),
        })
    }
    fn ssl_fc(&self) -> bool {
        self.ssl
    }
    fn ssl_sni(&self) -> Option<&[u8]> {
        self.sni.as_deref()
    }
    fn ssl_client_cert(&self) -> Option<&[u8]> {
        self.client_cert.as_deref()
    }
    fn ssl_front_cert(&self) -> Option<&[u8]> {
        self.front_cert.as_deref()
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
    fn front_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.accepted
    }
    fn front_conn(&self) -> Option<FrontConn> {
        self.front
    }
    fn timers(&self) -> Option<Timers> {
        self.timers
    }
    fn request_number(&self) -> Option<u64> {
        self.number
    }
    fn tls_session(&self) -> Option<TlsSession> {
        self.tls_session
    }
    fn backend_conn(&self) -> Option<BackConn> {
        self.backend
    }
    fn backend_alpn(&self) -> Option<&[u8]> {
        self.backend_alpn.as_deref()
    }
    fn method(&self) -> Option<&[u8]> {
        self.method.as_deref()
    }
    fn url(&self) -> Option<&[u8]> {
        self.url.as_deref()
    }
    fn http_version(&self) -> Option<&[u8]> {
        self.version.as_deref()
    }
    fn req_header_count(&self) -> usize {
        self.headers.len()
    }
    fn req_header(&self, i: usize) -> Option<(&[u8], &[u8])> {
        self.headers.get(i).map(|(n, v)| (n.as_slice(), v.as_slice()))
    }
    fn req_body(&self) -> Option<&[u8]> {
        self.body.as_deref()
    }
    fn status(&self) -> Option<u16> {
        self.status
    }
    fn res_header_count(&self) -> usize {
        self.res_headers.len()
    }
    fn res_header(&self, i: usize) -> Option<(&[u8], &[u8])> {
        self.res_headers.get(i).map(|(n, v)| (n.as_slice(), v.as_slice()))
    }
    fn in_response(&self) -> bool {
        self.response
    }
    fn req_payload(&self) -> Option<&[u8]> {
        self.req_payload.as_deref()
    }
    fn res_payload(&self) -> Option<&[u8]> {
        self.res_payload.as_deref()
    }
    fn payload_may_change(&self) -> bool {
        self.may_change
    }
    fn var(&self, name: &str) -> Option<Sample<'_>> {
        self.vars.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone())
    }
    fn write_var(&self, name: &str, value: Option<Sample<'static>>) {
        self.var_writes.borrow_mut().push((name.to_owned(), value));
    }
    fn write_capture(&self, response: bool, id: usize, text: Vec<u8>) {
        self.capture_writes.borrow_mut().push((response, id, text));
    }
    fn debug_event(&self, prefix: &str, sample: &[u8]) {
        self.events.borrow_mut().push(format!("{prefix}: {}", String::from_utf8_lossy(sample)));
    }
}
