//! The access log of the TCP listeners, as it is written by the program.

use crate::support;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, UdpSocket};
use std::process::{ChildStdout, Command, Stdio};
use std::time::Duration;

use support::{BIN, Proc, connect, free_port, write_config};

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
