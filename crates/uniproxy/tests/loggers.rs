//! `loggers` lists: `log to <name>` sends each line to a list as well, and `do-log to <name>`
//! sends one `do-log` line to the list only. The lists are syslog targets, read here over UDP.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, UdpSocket};
use std::process::{ChildStdout, Stdio};
use std::time::Duration;

use crate::support::{BIN, Proc, connect, free_port, write_config};

fn echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            let _ = s.write_all(&got);
        }
    });
    addr
}

fn start(name: &str, text: &str) -> (Proc, ChildStdout) {
    let mut child = std::process::Command::new(BIN).arg("-c").arg(write_config(name, text)).args(["--threads", "1"]).stdout(Stdio::piped()).spawn().unwrap();
    let out = child.stdout.take().unwrap();
    (Proc(child), out)
}

/// The text of the next syslog datagram.
fn told(syslog: &UdpSocket) -> String {
    let mut buf = [0u8; 2048];
    let n = syslog.recv(&mut buf).unwrap();
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn one_client(port: u16) {
    let mut c = connect(port);
    c.write_all(b"hello").unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut got = String::new();
    let _ = c.read_to_string(&mut got);
}

#[test]
fn log_to_sends_each_line_to_the_list_as_well() {
    let syslog = UdpSocket::bind("127.0.0.1:0").unwrap();
    syslog.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (port, to) = (free_port(), echo());
    let text = format!(
        "loggers:\n  audit:\n    - \"udp@{} local0\"\nlog: {{ access: stdout, tcp_format: \"%ci\", to: [audit] }}\ntcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{to}\"]\n    health: off\n",
        syslog.local_addr().unwrap()
    );
    let (_p, mut out) = start("loggers-to", &text);
    one_client(port);
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(&mut out), &mut line).unwrap();
    assert_eq!(line.trim_end(), "127.0.0.1");
    assert!(told(&syslog).contains("127.0.0.1"));
}

#[test]
fn do_log_to_sends_its_line_to_the_list_only() {
    let syslog = UdpSocket::bind("127.0.0.1:0").unwrap();
    syslog.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (port, to) = (free_port(), echo());
    let text = format!(
        "loggers:\n  audit:\n    - \"udp@{} local0\"\nlog_profiles:\n  p:\n    steps: {{ tcp_req_cont: {{ format: \"AUDIT %ci\" }} }}\nlog: {{ access: stdout, tcp_format: \"%ci\" }}\ntcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{to}\"]\n    health: off\n    tcp_request:\n      - \"inspect-delay 2s\"\n      - \"content do-log profile p to audit\"\n",
        syslog.local_addr().unwrap()
    );
    let (_p, mut out) = start("loggers-do-log-to", &text);
    one_client(port);
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(&mut out), &mut line).unwrap();
    let datagram = told(&syslog);
    assert!(datagram.contains("AUDIT 127.0.0.1"), "{datagram}");
    assert_eq!(line.trim_end(), "127.0.0.1", "the listener's own line is still written once");
}


/// A profile's `tag` is the program name of its lines in syslog: the line of a `do-log` with that
/// profile carries it, and the listener's own line keeps the log's tag.
#[test]
fn a_profile_tag_names_its_lines_in_syslog() {
    let syslog = UdpSocket::bind("127.0.0.1:0").unwrap();
    syslog.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (port, to) = (free_port(), echo());
    let text = format!(
        "log: {{ access: off, tag: uniproxy, targets: [\"udp@{} local0\"], tcp_format: \"%ci\" }}\nlog_profiles:\n  p:\n    tag: auditx\n    steps: {{ tcp_req_cont: {{ format: \"AUDIT %ci\" }} }}\ntcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [\"{to}\"]\n    health: off\n    tcp_request:\n      - \"inspect-delay 2s\"\n      - \"content do-log profile p\"\n",
        syslog.local_addr().unwrap()
    );
    let (_p, _out) = start("loggers-profile-tag", &text);
    one_client(port);
    // Each handle has its own ring, so the two datagrams may come in either order.
    let (first, second) = (told(&syslog), told(&syslog));
    assert!(first.contains("auditx") && first.contains("AUDIT 127.0.0.1") || second.contains("auditx") && second.contains("AUDIT 127.0.0.1"), "{first} / {second}");
}
