//! `tcp-request content` on bytes that have not all arrived: with `inspect-delay` a rule waits for
//! them, without it the first bytes decide.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::time::Duration;

use crate::support::{connect, free_port, start, write_config};

/// An echo server: answers what it got with `!` after the client ends its side.
fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            let _ = s.write_all(&got);
            let _ = s.write_all(b"!");
        }
    });
    port
}

/// Sends `first`, waits, sends `second`, and returns what the listener answered.
fn talk_in_parts(name: &str, rules: &str, first: &str, second: &str) -> String {
    let (port, to) = (free_port(), echo());
    let text = format!("tcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"127.0.0.1:{to}\"]\n    health: off\n    tcp_request:\n{rules}");
    let _p = start(&write_config(&format!("tcp-inspect-{name}"), &text));
    let mut c = connect(port);
    c.write_all(first.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let _ = c.write_all(second.as_bytes());
    let _ = c.shutdown(Shutdown::Write);
    let mut got = String::new();
    let _ = c.read_to_string(&mut got);
    got
}

#[test]
fn a_rule_waits_for_bytes_that_come_later_within_inspect_delay() {
    let rules = "      - \"inspect-delay 5s\"\n      - \"content reject if { req.payload(0,5) -m str hello }\"\n";
    assert_eq!(talk_in_parts("wait", rules, "he", "llo"), "");
}

#[test]
fn without_inspect_delay_the_first_bytes_decide() {
    let rules = "      - \"content reject if { req.payload(0,5) -m str hello }\"\n";
    assert_eq!(talk_in_parts("first", rules, "he", "llo"), "hello!");
}

#[test]
fn a_rule_that_does_not_match_the_later_bytes_lets_the_connection_through() {
    let rules = "      - \"inspect-delay 5s\"\n      - \"content reject if { req.payload(0,5) -m str hello }\"\n";
    assert_eq!(talk_in_parts("nomatch", rules, "he", "y"), "hey!");
}

#[test]
fn an_unless_condition_waits_for_bytes_that_come_later() {
    let rules = "      - \"inspect-delay 5s\"\n      - \"content reject unless { req.payload(0,5) -m str hello }\"\n";
    assert_eq!(talk_in_parts("unless-wait", rules, "he", "llo"), "hello!");
    assert_eq!(talk_in_parts("unless-no", rules, "he", "y"), "");
}

#[test]
fn a_regex_on_bytes_that_come_later_waits_for_them() {
    let rules = "      - \"inspect-delay 5s\"\n      - \"content reject if { req.payload(0,5) -m reg ^hel }\"\n";
    assert_eq!(talk_in_parts("regex", rules, "he", "llo"), "");
}

/// The example of HAProxy's manual: the size of the file decides, and it comes after other tokens.
#[test]
fn a_rule_waits_for_a_token_of_distcc() {
    let rules = "      - \"inspect-delay 5s\"\n      - \"content reject if { distcc_param(DOTI) gt 1000 }\"\n      - \"content accept if { distcc_param(DOTI) -m found }\"\n";
    let first = "DIST00000003ARGC00000001ARGV00000003gccDO";
    assert_eq!(talk_in_parts("distcc-small", rules, first, "TI00000002ab"), format!("{first}TI00000002ab!"));
    assert_eq!(talk_in_parts("distcc-large", rules, first, "TI00001000ab"), "");
}
