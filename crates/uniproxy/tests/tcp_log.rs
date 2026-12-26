//! The access log of the TCP listeners, as it is written by the program.

use crate::support;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, UdpSocket};
use std::process::{ChildStdout, Command, Stdio};
use std::time::Duration;

use support::{BIN, Proc, connect, free_port, tls, write_config};

fn echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            let _ = s.write_all(&got).and_then(|()| s.write_all(b"!"));
        }
    });
    addr
}

fn start(name: &str, config: &str) -> (Proc, ChildStdout) {
    let mut child = Command::new(BIN).arg("-c").arg(write_config(name, config)).args(["--threads", "1"]).stdout(Stdio::piped()).spawn().unwrap();
    let out = child.stdout.take().unwrap();
    (Proc(child), out)
}

/// A client that sends `text` and takes the answer.
fn says(port: u16, text: &str) {
    let mut c = connect(port);
    c.write_all(text.as_bytes()).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut got = String::new();
    c.read_to_string(&mut got).unwrap();
    assert_eq!(got, format!("{text}!"));
}

fn first(out: ChildStdout, count: usize) -> Vec<String> {
    BufReader::new(out).lines().take(count).map(Result::unwrap).collect()
}

/// The first `count` lines after clients that send this, one after the other.
fn lines(name: &str, log: &str, listener: &str, clients: &[&str], count: usize) -> (Vec<String>, u16, SocketAddr) {
    let (port, to) = (free_port(), echo());
    let text = format!("log: {{ {log} }}\ntcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{to}\"]\n    health: off\n{listener}");
    let (_p, out) = start(name, &text);
    clients.iter().for_each(|sent| says(port, sent));
    (first(out, count), port, to)
}

#[test]
fn a_line_of_ours_for_each_connection() {
    let (seen, port, to) = lines("tcp-log", "access: stdout", "", &["hello", ""], 2);
    let words: Vec<Vec<&str>> = seen.iter().map(|l| l.split(' ').collect()).collect();
    // time client listener listener/server status in out ms end
    let place = format!("tcp:127.0.0.1:{port}");
    let server = format!("{place}/{to}");
    assert_eq!(words[0].len(), 9, "{seen:?}");
    assert_eq!([words[0][2], words[0][3], words[0][4]], [&*place, &*server, "-"]);
    assert_eq!([words[0][5], words[0][6], words[0][8]], ["5", "6", "--"]);
    assert_eq!([words[1][5], words[1][6], words[1][8]], ["0", "1", "--"]);
}

#[test]
fn the_format_of_the_sites_is_not_that_of_the_listeners() {
    let (seen, port, _) = lines("tcp-log-haproxy", "access: stdout, format: httplog", "", &["hello"], 1);
    // 127.0.0.1:1234 [23/Dec/2026:07:00:00.000] frontend backend/server Tw/Tc/Tt B ts ac/fc/bc/sc/rc sq/bq
    let words: Vec<&str> = seen[0].split(' ').collect();
    assert_eq!(words[2], format!("tcp:127.0.0.1:{port}"), "{seen:?}");
    assert_eq!([words[5], words[6]], ["6", "--"], "{seen:?}");
    assert!(words[7].ends_with("/0"), "no retries: {seen:?}");

    let (seen, ..) = lines("tcp-log-own", "access: stdout, tcp_format: \"%ci %U %B %ts\"", "", &["hello"], 1);
    assert_eq!(seen, ["127.0.0.1 5 6 --"]);
}

#[test]
fn a_line_has_what_the_proxy_knows_of_the_connection() {
    let format = "%[be_name] %[srv_name] %[nbsrv] %[req.bytes_in] %[res.bytes_out] %[txn.sess_term_state] %[txn.conn_retries]";
    let (seen, port, to) = lines("tcp-log-facts", &format!("access: stdout, tcp_format: \"{format}\""), "", &["hello"], 1);
    assert_eq!(seen, [format!("tcp:127.0.0.1:{port} {to} 1 5 6 -- 0")]);
}

/// Its stages make up the time of a connection: here the PROXY header is late, and the only
/// place at the server is taken by the client before.
#[test]
fn the_times_of_a_connection() {
    let (port, to) = (free_port(), echo());
    let format = "%Th %Tw %Tc %Td %Ta %Tt %sq/%bq %sc/%bc";
    let text = format!(
        "log: {{ access: stdout, tcp_format: \"{format}\" }}\ntcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: {{ addr: \"{to}\", max_connections: 1 }}\n    health: off\n    accept_proxy: true\n    timeouts: {{ queue: 5s }}\n"
    );
    let (_p, out) = start("tcp-log-times", &text);
    let header = b"PROXY TCP4 192.0.2.1 192.0.2.2 1000 2000\r\n";
    let mut holds = connect(port);
    holds.write_all(header).and_then(|()| holds.write_all(b"a")).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let mut waits = connect(port);
    std::thread::sleep(Duration::from_millis(80));
    waits.write_all(header).unwrap();
    std::thread::sleep(Duration::from_millis(90));
    for mut c in [holds, waits] {
        c.shutdown(Shutdown::Write).unwrap();
        c.read_to_string(&mut String::new()).unwrap();
    }
    let seen = first(out, 2);
    let words: Vec<&str> = seen[1].split(' ').collect();
    let t: Vec<i64> = words[..6].iter().map(|w| w.parse().unwrap()).collect();
    let [th, tw, tc, td, ta, tt] = t[..] else { panic!("{seen:?}") };
    // The proxy accepts when it gets to it: on a busy machine some of the time has passed by then.
    assert!(th >= 40 && tw >= 40, "{seen:?}");
    // Each is cut to a whole millisecond.
    assert!((0..=4).contains(&(tt - th - tw - tc - td)) && (0..=1).contains(&(tt - th - ta)), "{seen:?}");
    assert_eq!(words[6..], ["0/0", "1/1"], "{seen:?}");
}

#[test]
fn the_rules_of_a_listener_capture_for_its_line() {
    let rules = "    tcp_request:\n      - \"inspect-delay 5s\"\n      - \"content capture src len 3\"\n      - \"content capture req.payload(0,4) len 2\"\n";
    let (seen, ..) = lines("tcp-log-capture", "access: stdout, tcp_format: \"%hr %[capture.req.hdr(1)]\"", rules, &["hello"], 1);
    assert_eq!(seen, ["{127|he} he"]);
}

/// At accept, on the first bytes, and at the end.
#[test]
fn a_line_has_the_way_to_the_client_and_to_the_server() {
    let rules = "    tcp_request:\n      - \"connection set-var(sess.early) fc_rtt(us)\"\n      - \"inspect-delay 5s\"\n      - \"content set-var(sess.later) fc_rtt(us) if { req.len gt 0 }\"\n";
    let format = "%[var(sess.early)] %[var(sess.later)] %[fc_rtt(us)] %[bc_rtt(us)] %ts %[fc_nb_streams]%[fc_glitches]%[bc_nb_streams]%[bc_glitches] %[fs.id]%[bs.id]%[fs.aborted]%[bs.aborted] %[cpu_calls] %[cpu_ns_tot]";
    let (seen, ..) = lines("tcp-log-path", &format!("access: stdout, tcp_format: \"{format}\""), rules, &["hello"], 1);
    let words: Vec<&str> = seen[0].split(' ').collect();
    assert!(words[..4].iter().all(|us| us.parse::<u32>().is_ok()), "{seen:?}");
    assert_eq!(words[4..7], ["--", "1010", "0000"]);
    assert!(words[7..].iter().all(|n| n.parse::<u64>().is_ok_and(|n| n > 0)), "{seen:?}");
}

/// Nothing else reads the ClientHello here: the handshake keeps it for the line alone.
#[test]
fn a_line_has_what_the_client_offered_in_its_handshake() {
    let (port, to) = (free_port(), echo());
    let pem = write_config("tcp-log-hello-cert", &tls::leaf(&["t.test"]).both());
    let text = format!(
        "log: {{ access: stdout, tcp_format: \"%[ssl_fc_cipherlist_hex] %[ssl_fc_sni]\" }}\ntcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{to}\"]\n    health: off\n    tls: {{ cert: \"{0}\", key: \"{0}\" }}\n",
        pem.display()
    );
    let (_p, out) = start("tcp-log-hello", &text);
    assert_eq!(tls::talk(tls::handshake(port, "t.test", &[], None).unwrap(), "hello"), "hello!");
    let line = first(out, 1).remove(0);
    let (suites, name) = line.split_once(' ').unwrap();
    assert!(suites.contains("1301") && suites.len() % 4 == 0 && name == "t.test", "{line}");
}

#[test]
fn json_has_no_fields_of_a_request() {
    let (seen, ..) = lines("tcp-log-json", "access: stdout, format: json", "", &["hello"], 1);
    assert!(seen[0].starts_with('{') && seen[0].ends_with('}'), "{seen:?}");
    assert!(!seen[0].contains("\"method\"") && !seen[0].contains("\"status\""), "{seen:?}");
}

#[test]
fn a_connection_without_a_byte_can_be_left_out() {
    let (seen, ..) = lines("tcp-log-null", "access: stdout, tcp_format: \"%U\"", "    dontlog_null: true\n", &["", "abc"], 1);
    assert_eq!(seen, ["3"]);
}

#[test]
fn a_listener_can_be_left_out() {
    let (quiet, told, to) = (free_port(), free_port(), echo());
    let listener = |port: u16, more: &str| format!("  - listen: \"127.0.0.1:{port}\"\n    to: [\"{to}\"]\n    health: off\n{more}");
    let text = format!("log: {{ access: stdout, tcp_format: \"%U\" }}\ntcp:\n{}{}", listener(quiet, "    log: false\n"), listener(told, ""));
    let (_p, out) = start("tcp-log-off", &text);
    says(quiet, "a");
    says(told, "abc");
    assert_eq!(first(out, 1), ["3"]);
}

/// `separate_errors` and `set-log-level`, at a syslog target.
#[test]
fn syslog_gets_the_level_of_each_connection() {
    let syslog = UdpSocket::bind("127.0.0.1:0").unwrap();
    syslog.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (fine, refused, chosen, to) = (free_port(), free_port(), free_port(), echo());
    let listener = |port: u16, to: &str, more: &str| format!("  - listen: \"127.0.0.1:{port}\"\n    to: [\"{to}\"]\n    health: off\n    retries: 0\n{more}");
    let text = format!(
        "log: {{ access: off, separate_errors: true, tcp_format: \"%ts\", targets: [\"udp@{} local0\"] }}\ntcp:\n{}{}{}",
        syslog.local_addr().unwrap(),
        listener(fine, &to.to_string(), ""),
        listener(refused, &format!("127.0.0.1:{}", free_port()), ""),
        listener(chosen, &to.to_string(), "    tcp_request:\n      - \"content set-log-level notice\"\n"),
    );
    let (_p, _out) = start("tcp-log-levels", &text);
    let told = || {
        let mut line = [0; 1024];
        let n = syslog.recv(&mut line).unwrap();
        let line = String::from_utf8_lossy(&line[..n]).into_owned();
        (line[..line.find('>').unwrap() + 1].to_owned(), line.trim_end().rsplit(' ').next().unwrap().to_owned())
    };
    let is = |level: &str, end: &str| (level.to_owned(), end.to_owned());
    // local0 is 16 * 8; info 6, err 3, notice 5.
    says(fine, "a");
    assert_eq!(told(), is("<134>", "--"));
    assert_eq!(connect(refused).read(&mut [0]).unwrap_or(0), 0);
    assert_eq!(told(), is("<131>", "SC"));
    says(chosen, "a");
    assert_eq!(told(), is("<133>", "--"));
}

#[test]
fn json_may_have_fields_of_our_own() {
    let (seen, ..) = lines("tcp-log-fields", "access: stdout, format: json, fields: { who: \"%[src]\", b: \"%B\" }", "    log: { fields: { b: \"in %U\" } }\n", &["hello"], 1);
    assert!(seen[0].ends_with(",\"who\":\"127.0.0.1\",\"b\":\"in 5\"}"), "{seen:?}");
}
