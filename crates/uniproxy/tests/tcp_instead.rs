//! TCP listeners that ask no server: `return` gives every client a text, and `pass` gives the client to an HTTP
//! address of the same process.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::support::tls::{handshake, leaf, seen, talk};
use crate::support::master::wait_for;
use crate::support::{BIN, Proc, api, connect, free_port, start, write_config};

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

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const ASK: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n";

/// The connections of a frontend now, as `show stat` has them.
fn open_at(admin: u16, frontend: &str) -> u32 {
    let stat = api(admin, TOKEN, "show stat");
    let row = stat.lines().find(|l| l.starts_with(&format!("{frontend},FRONTEND,"))).unwrap_or_else(|| panic!("no {frontend} in {stat}"));
    row.split(',').nth(4).unwrap().parse().unwrap()
}

/// How the connection ended, and after what time.
fn ended(mut s: TcpStream) -> (String, Duration) {
    let (since, mut said) = (Instant::now(), Vec::new());
    let _ = s.read_to_end(&mut said);
    (String::from_utf8(said).unwrap(), since.elapsed())
}

/// Who is given on to an HTTP address is one of its clients: when it is full, disabled or shut, nobody gets around that.
/// Who waits for it is seen at the listener that it came to, not for ever, and not after it has hung up.
#[test]
fn the_limits_of_the_address_hold_for_those_who_are_given_on() {
    let (front, inside, admin) = (free_port(), free_port(), free_port());
    // A server that says something when it is told to.
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let text = format!(
        "log: {{ access: off }}\napi: {{ token: {TOKEN} }}\nlisten:\n  http: off\n  https: off\n  admin: \"127.0.0.1:{admin}\"\n  more: {{ inside: {{ address: \"127.0.0.1:{inside}\", max_connections: 1 }} }}\n\
         sites:\n  \"*@inside\": {{ to: \"{}\", health: off }}\ntcp:\n  - listen: \"127.0.0.1:{front}\"\n    timeouts: {{ queue: 2s }}\n    pass: inside\n",
        server.local_addr().unwrap()
    );
    let _running = start(&write_config("tcp-pass-limits", &text));
    let given = |sent: &[u8]| {
        let mut s = connect(front);
        s.write_all(sent).unwrap();
        s
    };
    let answers = |mut to: TcpStream| {
        let mut seen = [0; 4096];
        let _ = to.read(&mut seen).unwrap();
        to.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").unwrap();
    };
    let is_open = |here: u32, there: u32, what: &str| {
        let front = format!("tcp:127.0.0.1:{front}");
        wait_for(what, Duration::from_secs(1), || (open_at(admin, &front), open_at(admin, "inside")) == (here, there));
    };
    let first = given(ASK);
    let of_first = server.accept().unwrap().0;
    is_open(0, 1, "the first one is a client of the address");
    let gone = given(ASK);
    is_open(1, 1, "the second one waits");
    assert_eq!(api(admin, TOKEN, "show sess").lines().filter(|l| l.contains(&format!("tcp:127.0.0.1:{front}"))).count(), 1);
    drop(gone);
    is_open(0, 1, "and is forgotten when it goes");

    let (said, after) = ended(given(ASK));
    assert!(said.is_empty() && after > Duration::from_millis(1500) && after < Duration::from_secs(4), "{said:?} after {after:?}");
    let next = given(ASK);
    is_open(1, 1, "another one waits");
    answers(of_first);
    assert!(ended(first).0.ends_with("hi"));
    answers(server.accept().unwrap().0);
    assert!(ended(next).0.ends_with("hi"), "it has got the place of the first one");
    is_open(0, 0, "all have gone");

    assert_eq!(api(admin, TOKEN, "disable frontend inside"), "");
    let (said, after) = ended(given(ASK));
    assert!(said.is_empty() && after < Duration::from_secs(4), "{said:?} after {after:?}");
    let waits = given(ASK);
    is_open(1, 0, "it waits until the frontend is enabled");
    assert_eq!(api(admin, TOKEN, "enable frontend inside"), "");
    answers(server.accept().unwrap().0);
    assert!(ended(waits).0.ends_with("hi"));

    assert_eq!(api(admin, TOKEN, "shutdown frontend inside"), "");
    for _ in 0..3 {
        let (said, after) = ended(given(ASK));
        assert!(said.is_empty() && after < Duration::from_secs(1), "{said:?} after {after:?}");
    }
    server.set_nonblocking(true).unwrap();
    assert!(server.accept().is_err(), "nobody has asked the server");
}

/// An address that takes clients from its proxies only does so whoever gives them on. What a proxy says of its client is
/// read once: by the listener, if it was told to, and else by the address.
#[test]
fn an_address_behind_proxies_takes_no_others() {
    let proxy = "PROXY TCP4 9.8.7.6 1.2.3.4 4711 443\r\n";
    let ask = String::from_utf8(ASK.to_vec()).unwrap();
    // What the address takes, its rules, whether the listener reads the header, what is sent, and who the client is.
    for (takes, rule, listener_reads, sent, client) in [
        ("{ from: [192.0.2.0/24] }", "", false, format!("{proxy}{ask}"), None),
        ("{ from: [192.0.2.0/24] }", "", false, ask.clone(), None),
        ("{ from: [192.0.2.0/24] }", "", true, format!("{proxy}{ask}"), Some("9.8.7.6")),
        ("{ from: [127.0.0.0/8] }", "", false, format!("{proxy}{ask}"), Some("9.8.7.6")),
        ("accept", "", false, format!("{proxy}{ask}"), Some("9.8.7.6")),
        ("accept", "", false, ask.clone(), None),
        ("accept", "", true, format!("{proxy}{ask}"), Some("9.8.7.6")),
        ("off", "connection expect-proxy layer4 if { src 127.0.0.1 }", false, format!("{proxy}{ask}"), Some("9.8.7.6")),
        ("off", "", false, ask.clone(), Some("127.0.0.1")),
    ] {
        let (front, inside) = (free_port(), free_port());
        let takes = if takes == "off" { String::new() } else { format!(", proxy_protocol: {takes}") };
        let rules = if rule.is_empty() { String::new() } else { format!(", tcp_request: [\"{rule}\"]") };
        let text = format!(
            "log: {{ access: off }}\nlisten:\n  http: off\n  https: off\n  more: {{ inside: {{ address: \"127.0.0.1:{inside}\"{takes}{rules} }} }}\n\
             sites:\n  \"*@inside\":\n    http_request: [\"return status 200 content-type text/plain lf-string \\\"of %[src]\\\"\"]\n    routes: [{{ redirect: {{ to: \"https://a.test/\" }} }}]\n\
             tcp:\n  - listen: \"127.0.0.1:{front}\"\n    accept_proxy: {listener_reads}\n    tcp_request: [\"inspect-delay 1s\", \"content accept if {{ req.len gt 4 }}\"]\n    pass: inside\n"
        );
        let _running = start(&write_config("tcp-pass-proxies", &text));
        let mut s = connect(front);
        // In two pieces: what the listener has read is not all of the header.
        s.write_all(&sent.as_bytes()[..10]).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let _ = s.write_all(&sent.as_bytes()[10..]);
        let (said, _) = ended(s);
        let of = said.starts_with("HTTP/1.1 200 ").then(|| said.rsplit_once("of ").unwrap().1);
        assert_eq!(of, client, "{takes}{rules}, the listener reads it: {listener_reads}, {sent:?}: {said}");
    }
}
