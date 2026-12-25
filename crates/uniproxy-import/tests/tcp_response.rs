//! `tcp-response` of a TCP listener: its lines go to the listener's `tcp_response`; in a backend
//! they are refused, since the listener is where the answer is decided.

use crate::common;
use common::*;

const LISTEN: &str = "listen web\n\x20 bind :8080\n\x20 mode tcp\n\x20 tcp-response content reject if { res.payload(0,5) -m str HELLO }\n\x20 tcp-response inspect-delay 2s\n\x20 server s1 127.0.0.1:9\n";

#[test]
fn the_lines_of_a_tcp_listener_are_carried_to_its_tcp_response() {
    let (cfg, _) = ok(LISTEN);
    let tcp = &cfg.tcp[0];
    let lines: Vec<&str> = tcp.tcp_response.iter().map(|l| l.text.as_str()).collect();
    assert_eq!(lines, ["content reject if { res.payload(0,5) -m str HELLO }", "inspect-delay 2s"]);
}

#[test]
fn tcp_response_in_a_backend_is_an_error_at_its_line() {
    let src = "listen web\n\x20 bind :8080\n\x20 mode tcp\n\x20 server s1 127.0.0.1:9\nbackend app\n\x20 mode tcp\n\x20 tcp-response content accept\n\x20 server s2 127.0.0.1:10\n";
    let d = fail(src);
    assert!(has_error(&d, 7, "tcp-response в backend TCP не переносится"), "{d:?}");
}
