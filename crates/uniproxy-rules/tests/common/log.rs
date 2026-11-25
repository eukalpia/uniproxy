//! A `LogInfo` with fixed values, for the log-format tests.
//!
//! [`Info::http_example`] is the connection of the HTTP example in configuration.txt 8.2.3,
//! [`Info::tcp_example`] the one of 8.2.2 and [`Info::https_example`] the one of 8.2.4 (with a
//! TLS frontend). [`Info::empty`] knows nothing, so every value is missing.

use std::net::SocketAddr;

use uniproxy_rules::logfmt::{LogInfo, LogTime};

#[derive(Clone, Debug, Default)]
pub struct Info {
    pub accept_date: Option<LogTime>,
    pub request_date: Option<LogTime>,
    pub local_utc_offset: i32,
    pub t_handshake: Option<i64>,
    pub t_idle: Option<i64>,
    pub t_request: Option<i64>,
    pub t_queue: Option<i64>,
    pub t_connect: Option<i64>,
    pub t_response: Option<i64>,
    pub t_active: Option<i64>,
    pub t_data: Option<i64>,
    pub t_total: Option<i64>,
    pub t_user: Option<i64>,
    pub t_tq: Option<i64>,
    pub partial: bool,
    pub status: Option<u32>,
    pub bytes_read: Option<u64>,
    pub bytes_uploaded: Option<u64>,
    pub frontend_name: Option<Vec<u8>>,
    pub frontend_ssl: bool,
    pub backend_name: Option<Vec<u8>>,
    pub server_name: Option<Vec<u8>>,
    pub log_origin: Option<&'static str>,
    pub term_state: Option<[u8; 2]>,
    pub term_cookie: Option<[u8; 2]>,
    pub actconn: Option<u64>,
    pub feconn: Option<u64>,
    pub beconn: Option<u64>,
    pub srv_conn: Option<u64>,
    pub srv_queue: Option<u64>,
    pub backend_queue: Option<u64>,
    pub retries: Option<u32>,
    pub redispatched: bool,
    pub request_counter: Option<u64>,
    pub log_counter: Option<u64>,
    pub pid: Option<u32>,
    pub thread_id: Option<u32>,
    pub client_addr: Option<SocketAddr>,
    pub frontend_addr: Option<SocketAddr>,
    pub backend_addr: Option<SocketAddr>,
    pub server_addr: Option<SocketAddr>,
    pub request_cookie: Option<Vec<u8>>,
    pub response_cookie: Option<Vec<u8>>,
    pub req_caps: Vec<Option<Vec<u8>>>,
    pub resp_caps: Vec<Option<Vec<u8>>>,
    pub method: Option<Vec<u8>>,
    pub uri: Option<Vec<u8>>,
    pub http_version: Option<Vec<u8>>,
    pub unique_id: Option<Vec<u8>>,
    pub hostname: Option<Vec<u8>>,
    pub ssl_version: Option<Vec<u8>>,
    pub ssl_cipher: Option<Vec<u8>>,
    pub fc_err: Option<u64>,
    pub ssl_fc_err: Option<u64>,
    pub ssl_c_err: Option<u64>,
    pub ssl_c_ca_err: Option<u64>,
    pub ssl_fc_is_resumed: Option<bool>,
}

fn addr(s: &str) -> Option<SocketAddr> {
    Some(s.parse().expect("socket address"))
}

fn bytes(s: &str) -> Option<Vec<u8>> {
    Some(s.as_bytes().to_vec())
}

impl Info {
    /// configuration.txt 8.2.3: `10.0.1.2:33317 [06/Feb/2009:12:14:14.655] http-in
    /// static/srv1 10/0/30/69/109 200 2750 - - ---- 1/1/1/1/0 0/0 {1wt.eu} {} "GET
    /// /index.html HTTP/1.1"`.
    pub fn http_example() -> Info {
        let at = LogTime {
            secs: 1_233_922_454,
            millis: 655,
        };
        Info {
            accept_date: Some(at),
            request_date: Some(at),
            t_handshake: Some(0),
            t_idle: Some(0),
            t_request: Some(10),
            t_queue: Some(0),
            t_connect: Some(30),
            t_response: Some(69),
            t_active: Some(109),
            t_data: Some(0),
            t_total: Some(109),
            t_user: Some(109),
            t_tq: Some(10),
            status: Some(200),
            bytes_read: Some(2750),
            bytes_uploaded: Some(96),
            frontend_name: bytes("http-in"),
            log_origin: Some("txn_close"),
            backend_name: bytes("static"),
            server_name: bytes("srv1"),
            term_state: Some(*b"--"),
            term_cookie: Some(*b"--"),
            actconn: Some(1),
            feconn: Some(1),
            beconn: Some(1),
            srv_conn: Some(1),
            srv_queue: Some(0),
            backend_queue: Some(0),
            retries: Some(0),
            request_counter: Some(7),
            log_counter: Some(42),
            pid: Some(14389),
            client_addr: addr("10.0.1.2:33317"),
            frontend_addr: addr("198.51.100.1:80"),
            backend_addr: addr("203.0.113.5:40001"),
            server_addr: addr("10.0.3.31:8000"),
            req_caps: vec![Some(b"1wt.eu".to_vec())],
            resp_caps: vec![None],
            method: bytes("GET"),
            uri: bytes("/index.html"),
            http_version: bytes("1.1"),
            unique_id: bytes("00001-u"),
            hostname: bytes("lb-01"),
            ..Info::default()
        }
    }

    /// configuration.txt 8.2.2: `10.0.1.2:33313 [06/Feb/2009:12:12:51.443] fnt bck/srv1
    /// 0/0/5007 212 -- 0/0/0/0/3 0/0`.
    pub fn tcp_example() -> Info {
        let at = LogTime {
            secs: 1_233_922_371,
            millis: 443,
        };
        Info {
            accept_date: Some(at),
            t_handshake: Some(0),
            t_queue: Some(0),
            t_connect: Some(0),
            t_total: Some(5007),
            t_active: Some(5007),
            t_user: Some(5007),
            bytes_read: Some(212),
            bytes_uploaded: Some(0),
            frontend_name: bytes("fnt"),
            backend_name: bytes("bck"),
            server_name: bytes("srv1"),
            term_state: Some(*b"--"),
            retries: Some(3),
            actconn: Some(0),
            feconn: Some(0),
            beconn: Some(0),
            srv_conn: Some(0),
            srv_queue: Some(0),
            backend_queue: Some(0),
            client_addr: addr("10.0.1.2:33313"),
            ..Info::default()
        }
    }

    /// The HTTP example of 8.2.4 on a TLS frontend.
    pub fn https_example() -> Info {
        Info {
            frontend_name: bytes("https-in"),
            frontend_ssl: true,
            ssl_version: bytes("TLSv1.3"),
            ssl_cipher: bytes("TLS_AES_256_GCM_SHA384"),
            fc_err: Some(0),
            ssl_fc_err: Some(0),
            ssl_c_err: Some(0),
            ssl_c_ca_err: Some(0),
            ssl_fc_is_resumed: Some(false),
            ..Info::http_example()
        }
    }

    /// Nothing known.
    pub fn empty() -> Info {
        Info::default()
    }
}

impl LogInfo for Info {
    fn accept_date(&self) -> Option<LogTime> {
        self.accept_date
    }
    fn request_date(&self) -> Option<LogTime> {
        self.request_date
    }
    fn local_utc_offset(&self) -> i32 {
        self.local_utc_offset
    }
    fn t_handshake(&self) -> Option<i64> {
        self.t_handshake
    }
    fn t_idle(&self) -> Option<i64> {
        self.t_idle
    }
    fn t_request(&self) -> Option<i64> {
        self.t_request
    }
    fn t_queue(&self) -> Option<i64> {
        self.t_queue
    }
    fn t_connect(&self) -> Option<i64> {
        self.t_connect
    }
    fn t_response(&self) -> Option<i64> {
        self.t_response
    }
    fn t_active(&self) -> Option<i64> {
        self.t_active
    }
    fn t_data(&self) -> Option<i64> {
        self.t_data
    }
    fn t_total(&self) -> Option<i64> {
        self.t_total
    }
    fn t_user(&self) -> Option<i64> {
        self.t_user
    }
    fn t_tq(&self) -> Option<i64> {
        self.t_tq
    }
    fn partial(&self) -> bool {
        self.partial
    }
    fn status(&self) -> Option<u32> {
        self.status
    }
    fn bytes_read(&self) -> Option<u64> {
        self.bytes_read
    }
    fn bytes_uploaded(&self) -> Option<u64> {
        self.bytes_uploaded
    }
    fn frontend_name(&self) -> Option<&[u8]> {
        self.frontend_name.as_deref()
    }
    fn frontend_ssl(&self) -> bool {
        self.frontend_ssl
    }
    fn backend_name(&self) -> Option<&[u8]> {
        self.backend_name.as_deref()
    }
    fn server_name(&self) -> Option<&[u8]> {
        self.server_name.as_deref()
    }
    fn log_origin(&self) -> Option<&str> {
        self.log_origin
    }
    fn term_state(&self) -> Option<[u8; 2]> {
        self.term_state
    }
    fn term_cookie(&self) -> Option<[u8; 2]> {
        self.term_cookie
    }
    fn actconn(&self) -> Option<u64> {
        self.actconn
    }
    fn feconn(&self) -> Option<u64> {
        self.feconn
    }
    fn beconn(&self) -> Option<u64> {
        self.beconn
    }
    fn srv_conn(&self) -> Option<u64> {
        self.srv_conn
    }
    fn srv_queue(&self) -> Option<u64> {
        self.srv_queue
    }
    fn backend_queue(&self) -> Option<u64> {
        self.backend_queue
    }
    fn retries(&self) -> Option<u32> {
        self.retries
    }
    fn redispatched(&self) -> bool {
        self.redispatched
    }
    fn request_counter(&self) -> Option<u64> {
        self.request_counter
    }
    fn log_counter(&self) -> Option<u64> {
        self.log_counter
    }
    fn pid(&self) -> Option<u32> {
        self.pid
    }
    fn thread_id(&self) -> Option<u32> {
        self.thread_id
    }
    fn client_addr(&self) -> Option<SocketAddr> {
        self.client_addr
    }
    fn frontend_addr(&self) -> Option<SocketAddr> {
        self.frontend_addr
    }
    fn backend_addr(&self) -> Option<SocketAddr> {
        self.backend_addr
    }
    fn server_addr(&self) -> Option<SocketAddr> {
        self.server_addr
    }
    fn request_cookie(&self) -> Option<&[u8]> {
        self.request_cookie.as_deref()
    }
    fn response_cookie(&self) -> Option<&[u8]> {
        self.response_cookie.as_deref()
    }
    fn request_captures(&self) -> usize {
        self.req_caps.len()
    }
    fn request_capture(&self, i: usize) -> Option<&[u8]> {
        self.req_caps.get(i)?.as_deref()
    }
    fn response_captures(&self) -> usize {
        self.resp_caps.len()
    }
    fn response_capture(&self, i: usize) -> Option<&[u8]> {
        self.resp_caps.get(i)?.as_deref()
    }
    fn method(&self) -> Option<&[u8]> {
        self.method.as_deref()
    }
    fn uri(&self) -> Option<&[u8]> {
        self.uri.as_deref()
    }
    fn http_version(&self) -> Option<&[u8]> {
        self.http_version.as_deref()
    }
    fn unique_id(&self) -> Option<&[u8]> {
        self.unique_id.as_deref()
    }
    fn hostname(&self) -> Option<&[u8]> {
        self.hostname.as_deref()
    }
    fn ssl_version(&self) -> Option<&[u8]> {
        self.ssl_version.as_deref()
    }
    fn ssl_cipher(&self) -> Option<&[u8]> {
        self.ssl_cipher.as_deref()
    }
    fn fc_err(&self) -> Option<u64> {
        self.fc_err
    }
    fn ssl_fc_err(&self) -> Option<u64> {
        self.ssl_fc_err
    }
    fn ssl_c_err(&self) -> Option<u64> {
        self.ssl_c_err
    }
    fn ssl_c_ca_err(&self) -> Option<u64> {
        self.ssl_c_ca_err
    }
    fn ssl_fc_is_resumed(&self) -> Option<bool> {
        self.ssl_fc_is_resumed
    }
}
