//! `log_forwards` end to end: syslog comes in over UDP and TCP and goes on to the targets with the
//! header it came with; a reload loses nothing.

use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::support::{Proc, api, connect, free_port, start, write_config};

const TOKEN: &str = "a-token-of-the-tests-long-enough";

/// Where the forwarder sends to.
struct Collector(UdpSocket);

impl Collector {
    fn new() -> Collector {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        Collector(s)
    }

    fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }

    /// The next line, without the LF that ends a datagram as in HAProxy.
    fn line(&self) -> String {
        let mut buf = [0u8; 4096];
        let n = self.0.recv(&mut buf).expect("a line within 15 s");
        let line = String::from_utf8_lossy(&buf[..n]);
        line.strip_suffix('\n').expect("a line ends").to_string()
    }

    /// Whether nothing comes for a while.
    fn is_silent(&self) -> bool {
        self.0.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        let silent = self.0.recv(&mut [0u8; 16]).is_err();
        self.0.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        silent
    }
}

struct Sender(UdpSocket, u16);

impl Sender {
    fn to(port: u16) -> Sender {
        Sender(UdpSocket::bind("127.0.0.1:0").unwrap(), port)
    }

    fn send(&self, message: &str) {
        self.0.send_to(message.as_bytes(), ("127.0.0.1", self.1)).unwrap();
    }
}

/// One forwarder and nothing else: no site is needed for that.
fn forwarder(name: &str, options: &str) -> Proc {
    start(&write_config(name, &format!("log_forwards:\n  in: {{ {options} }}\n")))
}

/// Waits until the forwarder is there, by its TCP port.
fn connected(port: u16) -> TcpStream {
    let s = connect(port);
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s
}

const NEW: &str = "<165>1 2003-10-11T22:14:15.003Z web1 app 77 ID47 [a@1 k=\"v\"] it broke";

#[test]
fn messages_go_on_with_the_header_they_came_with() {
    let out = Collector::new();
    let (udp, tcp) = (free_port(), free_port());
    let _p = forwarder("log-header", &format!("bind: \"127.0.0.1:{tcp}\", dgram_bind: \"127.0.0.1:{udp}\", log: [\"udp@127.0.0.1:{} local0\"]", out.port()));
    let mut stream = connected(tcp);
    // Both ways of framing in one connection, and the last line without its end.
    let old = "<34>Oct 11 22:14:15 web1 su[230]: it broke";
    stream.write_all(format!("{} {NEW}{old}\r\n<13>last", NEW.len()).as_bytes()).unwrap();
    assert_eq!(out.line(), NEW);
    assert_eq!(out.line(), old);
    drop(stream);
    assert!(out.line().ends_with(" 127.0.0.1 last"), "the name of the sender is filled in");

    let sender = Sender::to(udp);
    sender.send(NEW);
    assert_eq!(out.line(), NEW);
    // What looks like a second message is a part of the first one, with its LF escaped.
    sender.send(&format!("{NEW}\n<0>forged\n"));
    assert_eq!(out.line(), format!("{NEW}#0A<0>forged"));
}

#[test]
fn the_host_name_and_the_parsing_are_as_configured() {
    let out = Collector::new();
    let log = format!("log: [\"udp@127.0.0.1:{} format rfc5424 local0\"]", out.port());
    let (append, replace, raw) = (free_port(), free_port(), free_port());
    let config = format!(
        "log_forwards:\n\
         \x20 append: {{ dgram_bind: \"127.0.0.1:{append}\", host: append, {log} }}\n\
         \x20 replace: {{ dgram_bind: \"127.0.0.1:{replace}\", host: replace, {log} }}\n\
         \x20 raw: {{ dgram_bind: \"127.0.0.1:{raw}\", bind: \":{raw}\", dont_parse_log: true, log: [\"udp@127.0.0.1:{} local0\"] }}\n",
        out.port()
    );
    let _p = start(&write_config("log-host", &config));
    connected(raw);
    Sender::to(append).send(NEW);
    assert_eq!(out.line(), NEW.replace("web1", "web1,127.0.0.1"));
    Sender::to(replace).send(NEW);
    assert_eq!(out.line(), NEW.replace("web1", "127.0.0.1"));
    Sender::to(raw).send("<11>raw");
    assert_eq!(out.line(), "<11>raw");
}

/// The ports stay open through a reload, so every message arrives; a TCP sender is told to
/// connect again, and what it says meanwhile counts.
#[test]
fn a_reload_loses_no_message() {
    let out = Collector::new();
    let (udp, tcp) = (free_port(), free_port());
    let options = |format: &str| format!("bind: \"127.0.0.1:{tcp}\", dgram_bind: \"127.0.0.1:{udp}\", log: [\"udp@127.0.0.1:{} format {format} local0\"]", out.port());
    let p = forwarder("log-reload", &options("raw"));
    let mut stream = connected(tcp);
    stream.write_all(b"<13>first\n").unwrap();
    assert_eq!(out.line(), "first");

    write_config("log-reload", &format!("log_forwards:\n  in: {{ {} }}\n", options("priority")));
    let sender = Sender::to(udp);
    let (mut sent, mut got) = (0, Vec::new());
    let started = Instant::now();
    // Until the new configuration is there, and a while longer.
    while got.iter().filter(|line: &&String| line.starts_with('<')).count() < 20 {
        assert!(started.elapsed() < Duration::from_secs(30), "the new configuration never served: {sent} sent");
        if sent == 10 {
            assert!(Command::new("kill").args(["-HUP", &p.0.id().to_string()]).status().unwrap().success());
        }
        sender.send(&format!("<13>{sent}"));
        sent += 1;
        got.push(out.line());
        std::thread::sleep(Duration::from_millis(2));
    }
    let numbers: Vec<_> = got.iter().map(|l| l.trim_start_matches("<13>").parse::<u32>().unwrap()).collect();
    assert_eq!(numbers, (0..sent).collect::<Vec<_>>());

    assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0, "the sender is told");
    stream.write_all(b"<13>last words\n").unwrap();
    assert_eq!(out.line(), "last words");
    connected(tcp).write_all(b"<13>again\n").unwrap();
    assert_eq!(out.line(), "<13>again");
}

#[test]
fn maxconn_is_for_all_ports_together_and_the_others_wait() {
    let out = Collector::new();
    let (a, b) = (free_port(), free_port());
    let _p = forwarder("log-maxconn", &format!("bind: [\"127.0.0.1:{a}\", \"127.0.0.1:{b}\"], maxconn: 1, log: [\"udp@127.0.0.1:{} format raw local0\"]", out.port()));
    let mut first = connected(a);
    first.write_all(b"<13>one\n").unwrap();
    assert_eq!(out.line(), "one");
    let mut second = connected(b);
    second.write_all(b"<13>two\n").unwrap();
    assert!(out.is_silent(), "there is no place for the second connection yet");
    first.write_all(b"<13>three\n").unwrap();
    assert_eq!(out.line(), "three");
    drop(first);
    assert_eq!(out.line(), "two");
}

#[test]
fn a_sender_that_is_silent_or_sends_no_syslog_is_let_go() {
    let out = Collector::new();
    let tcp = free_port();
    let _p = forwarder("log-silent", &format!("bind: \"127.0.0.1:{tcp}\", timeout_client: 300ms, log: [\"udp@127.0.0.1:{} local0\"]", out.port()));
    let mut silent = connected(tcp);
    assert_eq!(silent.read(&mut [0u8; 1]).unwrap(), 0);
    let mut wrong = connected(tcp);
    wrong.write_all(b"999999 x").unwrap();
    // The end of the connection, or a reset.
    assert!(!matches!(wrong.read(&mut [0u8; 1]), Ok(1..)));
}

#[test]
fn received_messages_are_kept_in_a_ring_and_shown() {
    let (udp, tcp, admin) = (free_port(), free_port(), free_port());
    let config = format!(
        "listen: {{ admin: \"127.0.0.1:{admin}\" }}\n\
         api: {{ token: {TOKEN} }}\n\
         rings:\n\
         \x20 last: {{ description: \"What the machines say\", format: rfc3164 }}\n\
         log_forwards:\n\
         \x20 in: {{ bind: \"127.0.0.1:{tcp}\", dgram_bind: \"127.0.0.1:{udp}\", log: [\"ring@last local0\"] }}\n"
    );
    let _p = start(&write_config("log-ring", &config));
    connected(tcp);
    Sender::to(udp).send(NEW);
    let started = Instant::now();
    while api(admin, TOKEN, "show events last") != "<165>Oct 11 22:14:15 web1 app[77]: it broke\n" {
        assert!(started.elapsed() < Duration::from_secs(15), "{}", api(admin, TOKEN, "show events last"));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(api(admin, TOKEN, "show events").contains("last       : type=buffer, 0 dropped, What the machines say\n"));
}
