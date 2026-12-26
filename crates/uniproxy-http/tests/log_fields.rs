//! `log.fields`: own fields in the lines in JSON.

use crate::support::*;

#[test]
fn a_line_has_the_fields_of_the_configuration() {
    let b = answering(b"HTTP/1.1 200 OK\r\nx-app: 7\r\ncontent-length: 0\r\n\r\n");
    // (The rest of the block `log` goes where the format does.)
    let format = "json\"\n  fields:\n    agent: \"%[var(txn.agent)]\"\n    app: \"v%[var(txn.app)]/%ST\"\n    none: \"%[var(txn.none)]\"\n  tag: \"t";
    let lines = log_lines(format, &format!("    to: [\"{b}\"]\n    http_request: [\"set-var(txn.agent) req.fhdr(user-agent)\"]\n    http_response: [\"set-var(txn.app) res.hdr(x-app)\"]\n    log: {{ fields: {{ none: \"x\" }} }}\n"), 1, |p| {
        let r = one(p, b"GET /a HTTP/1.1\r\nhost: a.test\r\nuser-agent: a\"b\\ \xff,\"status\":1}\r\n\r\n").unwrap();
        assert_eq!(r.status, 200);
    });
    let end = lines[0].split_once("\"termination\":").unwrap().1;
    assert_eq!(end, "\"--\",\"agent\":\"a\\\"b\\\\ \u{fffd},\\\"status\\\":1}\",\"app\":\"v7/200\",\"none\":\"x\"}");
    assert!(lines[0].starts_with("{\"ts\":\"") && lines[0].contains("\"path\":\"/a\",\"status\":200,"), "{}", lines[0]);
}
