//! `log.fields`: own fields in the lines in JSON.

use crate::support::*;

/// They are kept for the log when nothing but such a field reads them.
#[test]
fn a_field_may_name_the_last_rule_and_the_one_that_waited() {
    let b = answering(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
    let rules = format!("    to: [\"{b}\"]\n    http_request:\n      - set-header x-a 1\n      - wait-for-body time 50ms at-least 4\n");
    let ask = |p| assert_eq!(one(p, b"POST / HTTP/1.1\r\nhost: a.test\r\ncontent-length: 4\r\n\r\nbo").unwrap().status, 408);
    let fields = "waits: \"%[waiting_entity]\"";
    let lines = log_lines(&format!("json\"\n  fields: {{ {fields} }}\n  tag: \"t"), &rules, 1, ask);
    assert!(lines[0].ends_with(",\"waits\":\"test.yaml:10\"}"), "{}", lines[0]);
    let lines = log_lines("json", &format!("{rules}    log: {{ fields: {{ {fields} }} }}\n"), 1, ask);
    assert!(lines[0].ends_with(",\"waits\":\"test.yaml:8\"}"), "{}", lines[0]);

    let rules = format!("    to: [\"{b}\"]\n    http_request:\n      - allow\n    log: {{ fields: {{ rule: \"%[last_entity]\", line: \"%[last_rule_line]\" }} }}\n");
    let lines = log_lines("json", &rules, 1, |p| assert_eq!(one(p, b"GET / HTTP/1.1\r\nhost: a.test\r\n\r\n").unwrap().status, 200));
    assert!(lines[0].ends_with(",\"rule\":\"test.yaml:7\",\"line\":\"7\"}"), "{}", lines[0]);
}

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
