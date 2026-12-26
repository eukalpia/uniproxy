//! Wire checks of `mysql`, `pgsql`, `ldap` and `ssl_hello` against fake servers that answer
//! with real protocol bytes: success, an error reply, a reply in single bytes, a truncated reply
//! followed by close, and garbage. Request bytes are compared with tcpcheck.c.

use uniproxy_acl::cond::AclSet;
use crate::support::check_all;

use std::sync::Arc;
use std::time::Duration;

use uniproxy_buf::Buf;
use uniproxy_config::model::{CheckKind, HealthCheck, InitState, MysqlMode};
use uniproxy_core::health::protocols::{self, LDAP_BIND_REQUEST, Protocol};
use uniproxy_core::health::CheckParams;
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_rt::{self as rt, TcpListener, TcpStream};

/// One step of a fake server's script.
#[derive(Clone)]
enum Step {
    /// Read whatever the client sends next.
    Recv,
    /// Send these bytes in one write.
    Send(Vec<u8>),
    /// Send these bytes one at a time, with a pause between them.
    Bytes(Vec<u8>),
}

/// Runs `script` for each accepted connection, then closes it.
fn fake(script: Vec<Step>) -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let script = Arc::new(script);
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let script = script.clone();
            rt::spawn(async move {
                for step in script.iter() {
                    match step {
                        Step::Recv => {
                            let _ = s.recv(rt::buf_pool().get()).await;
                        }
                        Step::Send(b) => {
                            let _ = s.send_all(Buf::from_vec(b.clone())).await;
                        }
                        Step::Bytes(b) => {
                            for byte in b {
                                if s.send_all(Buf::from_vec(vec![*byte])).await.0.is_err() {
                                    return;
                                }
                                rt::sleep(Duration::from_millis(2)).await;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// Connects to a fake server running `script` and runs the wire check `proto` on it.
fn check(proto: Protocol, script: Vec<Step>) -> Result<(), String> {
    rt::block_on(async move {
        let addr = fake(script);
        let conn = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        protocols::run(&conn, &proto).await
    })
}

fn mysql_user() -> Protocol {
    Protocol::Mysql { user: Some("haproxy".into()), mode: MysqlMode::Post41 }
}

fn mysql_packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut v = vec![n as u8, (n >> 8) as u8, (n >> 16) as u8, seq];
    v.extend_from_slice(payload);
    v
}

/// Protocol 10 greeting, server 8.0.36.
fn mysql_greeting() -> Vec<u8> {
    let mut p = vec![0x0a];
    p.extend_from_slice(b"8.0.36\0");
    p.extend_from_slice(&[1, 0, 0, 0]);
    p.extend_from_slice(b"abcdefgh\0");
    p.extend_from_slice(&[0xff, 0xf7, 0x21, 0x02, 0x00, 0x0f, 0x00]);
    p.extend_from_slice(&[0; 10]);
    p.extend_from_slice(b"abcdefghijkl\0mysql_native_password\0");
    mysql_packet(0, &p)
}

fn mysql_ok() -> Vec<u8> {
    mysql_packet(2, &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00])
}

fn mysql_err(code: u16, text: &str) -> Vec<u8> {
    let mut p = vec![0xff];
    p.extend_from_slice(&code.to_le_bytes());
    p.extend_from_slice(text.as_bytes());
    mysql_packet(2, &p)
}

#[test]
fn mysql_success_error_split_truncated_and_garbage() {
    let ok = vec![Step::Send(mysql_greeting()), Step::Recv, Step::Send(mysql_ok())];
    assert_eq!(check(mysql_user(), ok), Ok(()));

    let err = vec![Step::Send(mysql_greeting()), Step::Recv, Step::Send(mysql_err(1045, "Access denied for user 'haproxy'"))];
    let reason = check(mysql_user(), err).unwrap_err();
    assert!(reason.contains("1045") && reason.contains("Access denied"), "{reason}");

    let mut split = mysql_greeting();
    split.extend(mysql_ok());
    assert_eq!(check(mysql_user(), vec![Step::Bytes(split[..mysql_greeting().len()].to_vec()), Step::Recv, Step::Bytes(mysql_ok())]), Ok(()));
    assert!(check(mysql_user(), vec![Step::Bytes(mysql_greeting()), Step::Recv, Step::Bytes(mysql_ok()[..4].to_vec())]).is_err());

    let greeting = mysql_greeting();
    let truncated = vec![Step::Send(greeting[..10].to_vec())];
    assert!(check(mysql_user(), truncated).unwrap_err().contains("truncated"));
    let after_handshake = vec![Step::Send(mysql_greeting()), Step::Recv, Step::Send(mysql_ok()[..3].to_vec())];
    assert!(check(mysql_user(), after_handshake).unwrap_err().contains("truncated"));

    let garbage = vec![Step::Send(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec())];
    assert!(check(mysql_user(), garbage).is_err());
}

#[test]
fn mysql_without_user_judges_only_the_greeting() {
    assert_eq!(check(Protocol::Mysql { user: None, mode: MysqlMode::Post41 }, vec![Step::Send(mysql_greeting())]), Ok(()));
    let too_many = mysql_packet(0, &[0xff, 0x90, 0x04, b'T', b'o', b'o']);
    let reason = check(Protocol::Mysql { user: None, mode: MysqlMode::Post41 }, vec![Step::Send(too_many)]).unwrap_err();
    assert!(reason.contains("1168") && reason.contains("Too"), "{reason}");
}

#[test]
fn mysql_error_text_drops_control_characters() {
    let err = mysql_err(1045, "bad\x1b[31m\nuser");
    let reason = check(mysql_user(), vec![Step::Send(mysql_greeting()), Step::Recv, Step::Send(err)]).unwrap_err();
    // ESC and the newline go; the printable rest stays.
    assert_eq!(reason, "Layer7 MySQL error 1045: bad[31muser");
}

#[test]
fn mysql_request_is_the_handshake_of_tcpcheck_c() {
    // tcpcheck.c mysql41_req for user "haproxy": payload 41 bytes, sequence 1, then COM_QUIT.
    let mut want = vec![0x29, 0x00, 0x00, 0x01, 0x00, 0x82, 0x00, 0x00, 0x00, 0x80, 0x00, 0x01, 0x21];
    want.extend_from_slice(&[0; 23]);
    want.extend_from_slice(b"haproxy\0\0");
    want.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(protocols::mysql_request("haproxy", MysqlMode::Post41).unwrap(), want);

    // tcpcheck.c mysql40_req: payload 14 bytes.
    let mut pre = vec![0x0e, 0x00, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x01];
    pre.extend_from_slice(b"haproxy\0\0");
    pre.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(protocols::mysql_request("haproxy", MysqlMode::Pre41).unwrap(), pre);
    assert!(protocols::mysql_request("a\0b", MysqlMode::Post41).is_err());
}

fn pg_error(message: &str) -> Vec<u8> {
    let mut fields = Vec::new();
    for (kind, value) in [(b'S', "FATAL"), (b'C', "28P01"), (b'M', message)] {
        fields.push(kind);
        fields.extend_from_slice(value.as_bytes());
        fields.push(0);
    }
    fields.push(0);
    let mut out = vec![b'E'];
    out.extend_from_slice(&((fields.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&fields);
    out
}

fn pg_user() -> Protocol {
    Protocol::Pgsql { user: "haproxy".into() }
}

#[test]
fn pgsql_success_error_split_truncated_and_garbage() {
    let auth_ok = b"R\x00\x00\x00\x08\x00\x00\x00\x00".to_vec();
    assert_eq!(check(pg_user(), vec![Step::Recv, Step::Send(auth_ok.clone())]), Ok(()));

    let reason = check(pg_user(), vec![Step::Recv, Step::Send(pg_error("password authentication failed"))]).unwrap_err();
    assert!(reason.contains("password authentication failed"), "{reason}");

    assert_eq!(check(pg_user(), vec![Step::Recv, Step::Bytes(auth_ok)]), Ok(()));
    assert!(check(pg_user(), vec![Step::Recv, Step::Send(b"R\x00\x00".to_vec())]).is_err());
    assert!(check(pg_user(), vec![Step::Recv, Step::Send(b"HTTP/1.1 400 Bad\r\n".to_vec())]).is_err());
}

#[test]
fn pgsql_error_message_is_bounded_and_clean() {
    let huge = pg_error(&"\x07x".repeat(20_000));
    let reason = check(pg_user(), vec![Step::Recv, Step::Send(huge)]).unwrap_err();
    assert!(reason.len() < 400 && !reason.chars().any(char::is_control), "{reason:?}");
}

#[test]
fn pgsql_request_is_the_startup_message_of_tcpcheck_c() {
    // tcpcheck.c: length 15 + userlen, protocol 3.0, "user", the name, two NULs.
    let want = b"\x00\x00\x00\x16\x00\x03\x00\x00user\x00haproxy\x00\x00".to_vec();
    assert_eq!(protocols::pgsql_request("haproxy").unwrap(), want);
}

fn ldap_ok() -> Vec<u8> {
    vec![0x30, 0x0C, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]
}

#[test]
fn ldap_success_error_split_truncated_and_garbage() {
    assert_eq!(check(Protocol::Ldap, vec![Step::Recv, Step::Send(ldap_ok())]), Ok(()));

    let mut denied = ldap_ok();
    denied[9] = 0x31; // resultCode 49, invalidCredentials
    let reason = check(Protocol::Ldap, vec![Step::Recv, Step::Send(denied)]).unwrap_err();
    assert!(reason.contains("resultCode 49"), "{reason}");

    assert_eq!(check(Protocol::Ldap, vec![Step::Recv, Step::Bytes(ldap_ok())]), Ok(()));
    assert!(check(Protocol::Ldap, vec![Step::Recv, Step::Send(vec![0x30, 0x0C, 0x02, 0x01])]).is_err());
    assert!(check(Protocol::Ldap, vec![Step::Recv, Step::Send(b"HTTP/1.1 400 Bad Request\r\n".to_vec())]).is_err());
}

#[test]
fn ldap_length_beyond_the_read_limit_fails_at_once() {
    let mut huge = vec![0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF];
    huge.extend_from_slice(&[0; 8]);
    let reason = check(Protocol::Ldap, vec![Step::Recv, Step::Send(huge)]).unwrap_err();
    assert!(reason.contains("longer than 16 KiB"), "{reason}");
}

#[test]
fn ldap_bind_request_is_the_anonymous_bind_of_tcpcheck_c() {
    assert_eq!(LDAP_BIND_REQUEST.to_vec(), hex("300C020101600702010304008000"));
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn ssl_hello_accepts_a_tls_record_and_rejects_other_bytes() {
    let hello = vec![0x16, 0x03, 0x01, 0x00, 0x4a, 0x02];
    assert_eq!(check(Protocol::SslHello, vec![Step::Recv, Step::Send(hello.clone())]), Ok(()));
    assert_eq!(check(Protocol::SslHello, vec![Step::Recv, Step::Send(vec![0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28])]), Ok(()));
    assert_eq!(check(Protocol::SslHello, vec![Step::Recv, Step::Bytes(hello)]), Ok(()));
    // tcpcheck.c regex `^1[56]` on the bytes received when the peer closes: a lone 0x16 passes.
    assert_eq!(check(Protocol::SslHello, vec![Step::Recv, Step::Send(vec![0x16])]), Ok(()));
    assert!(check(Protocol::SslHello, vec![Step::Recv, Step::Send(b"HTTP/1.0 400 Bad\r\n".to_vec())]).is_err());
    assert!(check(Protocol::SslHello, vec![Step::Recv, Step::Send(vec![0x00, 0x01, 0x02, 0x03, 0x04])]).is_err());
}

#[test]
fn ssl_hello_request_is_the_client_hello_of_tcpcheck_c() {
    let req = protocols::ssl_hello_request(0x0102_0304);
    assert_eq!(req.len(), 126, "5-byte record header + 121 bytes");
    assert_eq!(&req[..11], &hex("1603000079010000750300")[..]);
    assert_eq!(&req[11..15], &[1, 2, 3, 4], "time field");
    assert_eq!(&req[15..43], b"HAPROXYSSLCHK\nHAPROXYSSLCHK\n");
    assert_eq!(&req[43..46], &[0x00, 0x00, 0x4E], "no session id, 78 bytes of suites");
    assert_eq!(&req[46..48], &[0x00, 0x01]);
    assert_eq!(&req[46 + 2 * 27..46 + 2 * 27 + 2], &[0x00, 0x2F], "suites 0x0001..0x001B then 0x002F..0x003A");
    assert_eq!(&req[124..], &[0x01, 0x00], "NULL compression");
}

#[test]
fn ldap_check_through_the_health_loop_marks_the_server_up() {
    rt::block_on(async {
        let addr = fake(vec![Step::Recv, Step::Send(ldap_ok())]);
        let h = HealthCheck { kind: CheckKind::Ldap, ..HealthCheck::default() };
        let params = CheckParams { every: Duration::from_millis(20), timeout: Duration::from_millis(500), rise: 1, fall: 1, init_state: InitState::FullyDown, ..CheckParams::compile(&h, &AclSet::new()).unwrap() };
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, params));
        for _ in 0..200 {
            if pool.servers()[0].is_up() {
                return;
            }
            rt::sleep(Duration::from_millis(5)).await;
        }
        panic!("an LDAP bind reply with resultCode 0 must mark the server UP");
    });
}

/// A server that says `reads`, one for each time that it is asked, and closes.
struct Says(std::cell::RefCell<std::collections::VecDeque<Vec<u8>>>);

impl rt::AsyncStream for Says {
    async fn recv(&self, mut buf: Buf) -> (std::io::Result<usize>, Buf) {
        let next = self.0.borrow_mut().pop_front().unwrap_or_default();
        assert_eq!(buf.append(&next), next.len(), "one read brings what a buffer takes at most");
        (Ok(next.len()), buf)
    }

    async fn send_all(&self, buf: Buf) -> (std::io::Result<()>, Buf) {
        (Ok(()), buf)
    }

    async fn shutdown_write(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One read may bring more than a check keeps of a reply.
#[test]
fn a_reply_that_is_longer_than_what_is_kept_fails_the_check() {
    let ask = |proto: Protocol, reads: &[usize]| {
        let says = Says(std::cell::RefCell::new(reads.iter().map(|&n| vec![0x01; n]).collect()));
        rt::block_on(async move { protocols::run(&says, &proto).await })
    };
    for proto in [Protocol::Spop, Protocol::Ldap, Protocol::SslHello, mysql_user(), Protocol::Pgsql { user: "u".into() }] {
        for reads in [&[20_480][..], &[10_000, 20_480], &[1, 16_383, 20_480], &[16_384, 5]] {
            assert!(ask(proto.clone(), reads).is_err(), "{proto:?} {reads:?}");
        }
    }
}

/// An AGENT-HELLO in two reads is read once, not from the start again.
#[test]
fn a_hello_in_pieces_is_taken_as_it_comes() {
    use uniproxy_spoe::{ClientConfig, ClientSession, Event};
    let hello = {
        // 4 bytes of length, then: type 101, flags FIN, stream 0, frame 0, and three pairs of a name and a value.
        let mut frame = vec![101, 0, 0, 0, 1, 0, 0];
        for (name, value) in [("version", &b"\x08\x032.0"[..]), ("max-frame-size", b"\x03\xf0\x33"), ("capabilities", b"\x08\x00")] {
            frame.push(name.len() as u8);
            frame.extend_from_slice(name.as_bytes());
            frame.extend_from_slice(value);
        }
        [&(frame.len() as u32).to_be_bytes()[..], &frame].concat()
    };
    let mut session = ClientSession::new(ClientConfig { healthcheck: true, pipelining: false, ..ClientConfig::default() }).unwrap();
    session.take_outbound();
    assert!(matches!(session.feed(&hello)[..], [Event::Ready(_)]), "the frame itself is right");
    let (a, b) = hello.split_at(9);
    let says = Says(std::cell::RefCell::new([a.to_vec(), b.to_vec()].into()));
    assert_eq!(rt::block_on(async move { protocols::run(&says, &Protocol::Spop).await }), Ok(()));
}
