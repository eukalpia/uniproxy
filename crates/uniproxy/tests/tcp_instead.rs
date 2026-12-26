//! TCP listeners that ask no server: `return` gives every client a text, and `pass` gives the client to an HTTP
//! address of the same process.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::support::tls::{handshake, leaf, seen, talk};
use crate::support::{BIN, Proc, connect, free_port, start, write_config};

/// All that comes until the connection ends.
fn all(mut s: std::net::TcpStream) -> String {
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    said
}

#[test]
fn every_client_gets_a_text() {
    let (plain, tls, pair) = (free_port(), free_port(), leaf(&["a.test"]));
    let pem = write_config("tcp-return-pem", &pair.both());
    let text = format!(
        "log: {{ access: stdout, tcp_format: \"%b %ts %B\" }}\ntcp:\n  - listen: \"127.0.0.1:{plain}\"\n    return: \"you are %[src]\\r\\n\"\n    tcp_request: [\"inspect-delay 5s\", \"content accept if {{ req.len gt 0 }}\"]\n    routes:\n      - {{ name: time, if: \"{{ req.payload(0,4) -m str TIME }}\", return: \"now\" }}\n  \
         - listen: \"127.0.0.1:{tls}\"\n    tls: {{ cert: \"{}\" }}\n    return: \"secret\"\n",
        pem.display()
    );
    let mut child = Command::new(BIN).arg("-c").arg(write_config("tcp-return", &text)).args(["--threads", "1"]).stdout(Stdio::piped()).spawn().unwrap();
    let out = child.stdout.take().unwrap();
    let _running = Proc(child);
    let ask = |sent: &[u8]| {
        let mut s = connect(plain);
        s.write_all(sent).unwrap();
        all(s)
    };
    // (Bytes that nobody reads would reset the connection, and the text would be lost.)
    let long = vec![b'x'; 40_000];
    assert_eq!([ask(b"hello"), ask(b"TIME?"), ask(&long)], ["you are 127.0.0.1\r\n", "now", "you are 127.0.0.1\r\n"]);
    assert_eq!(talk(handshake(tls, "a.test", &[], None).unwrap(), ""), "secret");
    let lines: Vec<String> = BufReader::new(out).lines().take(4).map(Result::unwrap).collect();
    let ends: Vec<&str> = lines.iter().map(|l| l.split_once(' ').unwrap().1).collect();
    assert_eq!(ends, ["LR 19", "LR 3", "LR 19", "LR 6"], "{lines:?}");
    assert!(lines[1].contains("time"), "{lines:?}");
}

/// One port for two worlds: a name of the TCP listener goes to its server with its bytes as they are, and
/// every other one to the sites.
#[test]
fn names_that_no_route_takes_go_to_the_sites() {
    let (front, web, mail, plain) = (free_port(), free_port(), free_port(), free_port());
    let (a, m) = (leaf(&["a.test"]), leaf(&["mail.test"]));
    let (a_pem, m_pem) = (write_config("tcp-pass-a", &a.both()), write_config("tcp-pass-m", &m.both()));
    let text = format!(
        "log: {{ access: off }}\nlisten:\n  http: off\n  https: \"127.0.0.1:{web}\"\n  more: {{ inside: \"127.0.0.1:{plain}\" }}\n\
         sites:\n  a.test:\n    tls: {{ cert: \"{0}\", key: \"{0}\" }}\n    http_request: [\"return status 200 content-type text/plain lf-string \\\"a %[src] %[ssl_fc_sni] %[dst_port]\\\"\"]\n    routes: [{{ redirect: {{ to: \"https://a.test/\" }} }}]\n  \
         \"*@inside\":\n    http_request: [\"return status 200 content-type text/plain lf-string \\\"inside %[src]\\\"\"]\n    routes: [{{ redirect: {{ to: \"https://a.test/\" }} }}]\n\
         tcp:\n  - listen: \"127.0.0.1:{front}\"\n    accept_proxy: true\n    health: off\n    tcp_request: [\"inspect-delay 5s\", \"content accept if {{ req.len gt 4 }}\"]\n    pass: https\n    routes:\n      \
         - {{ name: mail, if: \"{{ req.ssl_sni -i mail.test }}\", to: \"127.0.0.1:{mail}\" }}\n      - {{ name: plain, if: \"{{ req.payload(0,4) -m str 'GET ' }}\", pass: inside }}\n  \
         - listen: \"127.0.0.1:{mail}\"\n    tls: {{ cert: \"{1}\" }}\n    return: mail\n",
        a_pem.display(),
        m_pem.display()
    );
    let _running = start(&write_config("tcp-pass", &text));
    // The address of the site is there as well.
    assert_eq!(seen(web, "a.test"), Some(a.der.clone()));
    let greeted = |header: &str| {
        let mut s = connect(front);
        s.write_all(header.as_bytes()).unwrap();
        s
    };
    let proxy = "PROXY TCP4 9.8.7.6 1.2.3.4 4711 443\r\n";
    let tls = |name: &str, alpn: &[&[u8]]| {
        let config = uniproxy_tls::client_config(uniproxy_tls::RootsChoice::DangerousInsecureSkipVerifyForTestBackends, alpn).unwrap();
        let mut sock = greeted(proxy);
        let mut conn = rustls::ClientConnection::new(config, rustls::pki_types::ServerName::try_from(name.to_string()).unwrap()).unwrap();
        conn.complete_io(&mut sock).unwrap();
        rustls::StreamOwned::new(conn, sock)
    };
    let ask = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    for _ in 0..3 {
        let site = tls("a.test", &[]);
        assert_eq!(site.conn.peer_certificates().unwrap()[0].as_ref(), a.der);
        let said = talk(site, &ask("a.test"));
        assert!(said.starts_with("HTTP/1.1 200 ") && said.ends_with("a 9.8.7.6 a.test 443"), "{said}");
        let other = tls("mail.test", &[]);
        assert_eq!(other.conn.peer_certificates().unwrap()[0].as_ref(), m.der);
        assert_eq!(talk(other, ""), "mail");
        let mut s = greeted(proxy);
        s.write_all(ask("b.test").as_bytes()).unwrap();
        let said = all(s);
        assert!(said.ends_with("inside 9.8.7.6"), "{said}");
    }
    assert_eq!(tls("a.test", &[b"h2", b"http/1.1"]).conn.alpn_protocol(), Some(&b"h2"[..]));
    // Who says nothing is not held for ever, and holds nobody else.
    let mut silent = connect(front);
    silent.set_read_timeout(Some(Duration::from_secs(12))).unwrap();
    assert!(matches!(silent.read(&mut [0; 1]), Ok(0) | Err(_)));
}
