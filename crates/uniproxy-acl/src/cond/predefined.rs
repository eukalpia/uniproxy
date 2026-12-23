//! The predefined ACLs of section 7.4.


/// The predefined ACLs of section 7.4, as bodies compiled on demand.
pub(super) const PREDEFINED: &[(&str, &str)] = &[
    ("FALSE", "always_false"),
    ("TRUE", "always_true"),
    // Every parsed request has a version; a TCP session has none (7.4: req.proto_http).
    ("HTTP", "req.ver -m found"),
    ("HTTP_1.0", "req.ver -m str 1.0"),
    ("HTTP_1.1", "req.ver -m str 1.1"),
    ("HTTP_2.0", "req.ver -m str 2.0"),
    ("HTTP_3.0", "req.ver -m str 3.0"),
    ("HTTP_CONTENT", "req.hdr_val(content-length) -m int gt 0"),
    ("HTTP_URL_ABS", "url -m reg ^[^/:]*://"),
    ("HTTP_URL_SLASH", "url -m beg /"),
    ("HTTP_URL_STAR", "url -m str *"),
    ("LOCALHOST", "src 127.0.0.1/8 ::1"),
    ("METH_CONNECT", "method -m str CONNECT"),
    ("METH_DELETE", "method -m str DELETE"),
    ("METH_GET", "method -m str GET HEAD"),
    ("METH_HEAD", "method -m str HEAD"),
    ("METH_OPTIONS", "method -m str OPTIONS"),
    ("METH_POST", "method -m str POST"),
    ("METH_PUT", "method -m str PUT"),
    ("METH_TRACE", "method -m str TRACE"),
    ("RDP_COOKIE", "req.rdp_cookie_cnt -m int gt 0"),
    ("REQ_CONTENT", "req.len -m int gt 0"),
    ("WAIT_END", "wait_end"),
];

/// Names that are always defined (7.4) and can be used in conditions without declaration.
pub fn is_predefined(name: &str) -> bool {
    PREDEFINED.iter().any(|(n, _)| *n == name)
}
