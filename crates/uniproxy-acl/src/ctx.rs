//! What fetches can observe. Implemented by the HTTP/TCP layers.

use std::net::SocketAddr;

use crate::sample::Sample;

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
    fn alpn(&self) -> Option<&[u8]> {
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

    // --- Layer 7 response (`res.*`) ---
    fn status(&self) -> Option<u16> {
        None
    }
    fn res_header_count(&self) -> usize {
        0
    }
    fn res_header(&self, _i: usize) -> Option<(&[u8], &[u8])> {
        None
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

    // --- Stick tables (11.1) ---
    /// A stick-table action of a rule (`track-sc*`, `sc-inc-gpc*`, `sc-set-gpt*`, `sc-add-gpc`),
    /// applied at once so that later rules see it. Returns whether it took effect.
    fn stick(&self, _req: StickRequest<'_>) -> bool {
        false
    }
    /// Data `name` (`http_req_rate`, `gpc0`, ...) of the entry tracked by `sc<counter>`, or of
    /// the client's entry in `table` when given (HAProxy `sc_*` fetches).
    fn sc_value(&self, _counter: u8, _name: &str, _table: Option<&str>) -> Option<i64> {
        None
    }

    // --- Userlists (3.4) ---
    /// `http_auth(<userlist>)`: the user whose Basic credentials are valid in that userlist.
    fn http_auth(&self, _userlist: &str) -> Option<&str> {
        None
    }
    /// Calls `f` with every group of the user `http_auth` authenticated, until `f` returns true.
    fn http_auth_groups(&self, _userlist: &str, _f: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        false
    }
}

/// A stick-table action requested by a rule.
#[derive(Debug, Clone, Copy)]
pub enum StickRequest<'a> {
    /// `track-sc<counter> <key> [table <t>]`.
    Track { counter: u8, table: Option<&'a str>, key: &'a Sample<'a> },
    /// `sc-inc-gpc(<index>,<counter>)`, and the legacy `sc-inc-gpc0/1`.
    IncGpc { counter: u8, index: u8 },
    /// `sc-add-gpc(<index>,<counter>) <value>`.
    AddGpc { counter: u8, index: u8, value: u32 },
    /// `sc-set-gpt(<index>,<counter>) <value>`.
    SetGpt { counter: u8, index: u8, value: u32 },
}

/// A plain struct implementing [`Ctx`], for tests and tools.
#[derive(Debug, Default, Clone)]
pub struct TestCtx {
    pub src: Option<SocketAddr>,
    pub dst: Option<SocketAddr>,
    pub ssl: bool,
    /// The verified client certificate (DER), see [`Ctx::ssl_client_cert`].
    pub client_cert: Option<Vec<u8>>,
    pub sni: Option<Vec<u8>>,
    pub alpn: Option<Vec<u8>>,
    pub method: Option<Vec<u8>>,
    pub url: Option<Vec<u8>>,
    pub version: Option<Vec<u8>>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub body: Option<Vec<u8>>,
    pub status: Option<u16>,
    pub res_headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub counters: Vec<(String, Option<String>, i64)>,
    pub vars: Vec<(String, Sample<'static>)>,
    /// Bytes buffered from the client, for layer 6 fetches. `None` means no buffer.
    pub req_payload: Option<Vec<u8>>,
    /// Bytes buffered from the server.
    pub res_payload: Option<Vec<u8>>,
    /// See [`Ctx::payload_may_change`].
    pub may_change: bool,
}

impl TestCtx {
    /// A GET request for `url` from 192.0.2.1:40000 to 198.51.100.1:80.
    pub fn get(url: &str) -> TestCtx {
        TestCtx {
            src: Some("192.0.2.1:40000".parse().expect("addr")),
            dst: Some("198.51.100.1:80".parse().expect("addr")),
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

impl Ctx for TestCtx {
    fn src(&self) -> Option<SocketAddr> {
        self.src
    }
    fn dst(&self) -> Option<SocketAddr> {
        self.dst
    }
    fn counter(&self, name: &str, arg: Option<&str>) -> Option<i64> {
        self.counters.iter().find(|(n, a, _)| n == name && a.as_deref() == arg).map(|c| c.2)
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
    fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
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
}
