//! The PROXY header sent to a server first on a connection made for it (`send_proxy`), and what a
//! v2 header says besides the addresses (`proxy_v2`).

use std::io::Read;
use std::net::SocketAddr;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::ctx::{Ctx, TestCtx, TlsSession};
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_config::model::Config;
use uniproxy_core::announce::{Client, Introduction};
use uniproxy_core::lb::{Addrs, Algo, Pool, ServerSpec};
use uniproxy_core::proxy_protocol::{ProxyInfo, Tlvs, fields_of, kind, parse};
use uniproxy_core::tcp::SendProxy;
use uniproxy_core::upstream::{connect, connect_for};
use uniproxy_rt::{self as rt, AsyncStream};

const LIMIT: Duration = Duration::from_secs(2);

/// A plain listener on a fresh port that reads `n` bytes from the first connection, on a thread of
/// its own. `n` is given by a function of the port, which the header may carry.
fn reader(n: impl FnOnce(SocketAddr) -> usize) -> (SocketAddr, std::thread::JoinHandle<Vec<u8>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let n = n(addr);
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut got = vec![0; n];
        s.read_exact(&mut got).unwrap();
        got
    });
    (addr, h)
}

fn server(addr: SocketAddr, version: SendProxy) -> std::sync::Arc<uniproxy_core::lb::Server> {
    let spec = ServerSpec { send_proxy: version.into(), ..ServerSpec::new(Addrs::named("app:80", vec![addr])) };
    Pool::with_limits(vec![spec], Algo::RoundRobin).servers()[0].clone()
}

#[test]
fn the_header_of_the_client_comes_before_the_first_payload() {
    let line = |addr: SocketAddr| format!("PROXY TCP4 10.0.0.1 127.0.0.1 1000 {}\r\n", addr.port());
    let (addr, h) = reader(|a| line(a).len() + 2);
    let line = line(addr);
    rt::block_on(async {
        let s = server(addr, SendProxy::V1);
        let announced = s.introduction().announce(Some(Client::new("10.0.0.1:1000".parse().unwrap(), addr.into())), None);
        let c = connect_for(&s, announced.clone(), LIMIT).await.unwrap();
        assert_eq!(c.announced, announced);
        let (r, _) = c.send_all(uniproxy_buf::Buf::from_vec(b"hi".to_vec())).await;
        r.unwrap();
    });
    let got = h.join().unwrap();
    assert_eq!(got, [line.as_bytes(), b"hi"].concat());
}

#[test]
fn a_connection_without_a_client_announces_local() {
    let (addr, h) = reader(|_| b"PROXY UNKNOWN\r\n".len());
    rt::block_on(async {
        connect(&server(addr, SendProxy::V1), LIMIT).await.unwrap();
    });
    assert_eq!(h.join().unwrap(), b"PROXY UNKNOWN\r\n");
}

#[test]
fn a_server_without_send_proxy_gets_no_header() {
    let (addr, h) = reader(|_| 2);
    rt::block_on(async {
        let s = server(addr, SendProxy::Off);
        assert_eq!(s.introduction().announce(Some(Client::new(addr.into(), addr.into())), None), None);
        let c = connect(&s, LIMIT).await.unwrap();
        let (r, _) = c.send_all(uniproxy_buf::Buf::from_vec(b"hi".to_vec())).await;
        r.unwrap();
    });
    assert_eq!(h.join().unwrap(), b"hi");
}

fn compile(config: &Config) -> Result<Introduction, String> {
    let l = &config.tcp[0];
    Introduction::compile(&l.pool.backends[0], &l.pool.backend_tls, &l.pool.server_socket, &AclSet::new())
}

/// The introduction of a server with these lines in its block.
fn introduction(lines: &str) -> Result<Introduction, String> {
    let yaml = format!("tcp:\n  - listen: 127.0.0.1:1\n    to:\n      - addr: 127.0.0.1:2\n{lines}");
    let config = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{yaml}\n{e:?}"));
    compile(&config)
}

/// What a header for `known` says: whether it names a client, and its fields.
fn told(intro: &Introduction, client: Option<Client<'_>>, known: &TestCtx) -> (bool, Tlvs) {
    let announced = intro.announce(client, Some(known as &dyn Ctx)).unwrap();
    let (info, len) = parse(announced.header()).unwrap().unwrap();
    assert_eq!(len, announced.header().len());
    (matches!(info, ProxyInfo::Proxied(_)), fields_of(announced.header()))
}

const ANN: fn() -> Client<'static> = || Client { alpn: Some(b"h2"), ..Client::new("10.0.0.1:1000".parse().unwrap(), "10.0.0.2:443".parse().unwrap()) };

fn over_tls() -> TestCtx {
    let session = TlsSession { protocol: "TLSv1.3", cipher: Some("TLS_AES_128_GCM_SHA256"), key_bits: None, resumed: false, curve: None, faults: Default::default() };
    TestCtx { ssl: true, sni: Some(b"a.test".to_vec()), tls_session: Some(session), ..TestCtx::default() }
}

#[test]
fn the_fields_that_are_asked_for_are_sent() {
    let intro = introduction("        proxy_v2: { send: [tls_cipher, authority, checksum], fields: { 0xE1: \"%[src]:%[src_port]\", 224: \"a b\" } }\n").unwrap();
    assert!(intro.asks() && intro.version() == SendProxy::V2);
    let mut known = over_tls();
    known.src = Some("10.0.0.1:1000".parse().unwrap());
    let (named, got) = told(&intro, Some(ANN()), &known);
    assert!(named);
    assert_eq!(got.get(kind::ALPN), Some(&b"h2"[..]));
    assert_eq!(got.get(kind::AUTHORITY), Some(&b"a.test"[..]));
    assert_eq!(got.get(kind::SSL_VERSION), Some(&b"TLSv1.3"[..]));
    assert_eq!(got.get(kind::SSL_CIPHER), Some(&b"TLS_AES_128_GCM_SHA256"[..]));
    assert_eq!(got.get(kind::SSL).unwrap()[..5], [1, 0, 0, 0, 1], "without a certificate of the client");
    assert_eq!((got.get(0xE1), got.get(0xE0)), (Some(&b"10.0.0.1:1000"[..]), Some(&b"a b"[..])));
    assert!(got.get(kind::CRC32C).is_some());
    assert_eq!((got.get(kind::SSL_CN), got.get(kind::UNIQUE_ID)), (None, None), "nobody asked");
}

/// The proxy in front knows better which name the client asked for.
#[test]
fn a_name_that_was_announced_to_us_is_passed_on() {
    let intro = introduction("        proxy_v2: { send: [authority] }\n").unwrap();
    let mut known = over_tls();
    known.facts = vec![(Fact::Announced(kind::AUTHORITY), Sample::Str(b"front.test".as_slice().into()))];
    assert_eq!(told(&intro, Some(ANN()), &known).1.get(kind::AUTHORITY), Some(&b"front.test"[..]));
}

/// Bytes go out as they came in, whatever they are.
#[test]
fn a_field_can_be_passed_on_as_it_is() {
    let intro = introduction("        proxy_v2: { fields: { 0x20: \"%[fc_pp_tlv(SSL)]\" } }\n").unwrap();
    const RAW: &[u8] = &[1, 0, 0, 0, 1, b'"', b'%', 0xFF, b'\n'];
    let known = TestCtx { facts: vec![(Fact::Announced(kind::SSL), Sample::Str(RAW.into()))], ..TestCtx::default() };
    assert_eq!(told(&intro, Some(ANN()), &known).1.get(kind::SSL), Some(RAW));
}

/// A connection is kept for those who would be announced in the same words.
#[test]
fn clients_that_differ_in_a_field_are_announced_differently() {
    let intro = introduction("        proxy_v2: { send: [authority] }\n").unwrap();
    let of = |sni: &str| intro.announce(Some(ANN()), Some(&TestCtx { sni: Some(sni.into()), ..over_tls() }));
    assert_eq!(of("a.test"), of("a.test"));
    assert_ne!(of("a.test"), of("b.test"));
}

#[test]
fn a_health_check_names_nobody() {
    let intro = introduction("        proxy_v2: { send: [checksum, tls] }\n").unwrap();
    let header = intro.announce(None, None).unwrap();
    assert_eq!(parse(header.header()).unwrap().unwrap(), (ProxyInfo::Local, header.header().len()));
    assert!(fields_of(header.header()).get(kind::SSL).is_none());
}

#[test]
fn a_format_that_makes_no_sense_is_an_error_with_its_place() {
    let e = introduction("        proxy_v2: { fields: { 0xE1: \"%[nonsense]\" } }\n").unwrap_err();
    assert!(e.starts_with("t.yaml:5:") && e.contains("0xe1"), "{e}");
}

/// The name for TLS, if it is a format: also for a server that gets no header.
#[test]
fn the_name_of_the_client_is_a_part_of_what_is_said() {
    let of = |sni: &str, tls: bool| {
        let yaml = format!("tcp:\n  - listen: 127.0.0.1:1\n    to: {{ addr: \"127.0.0.1:2\", tls: {tls} }}\n    health: off\n    backend_tls: {{ sni: \"{sni}\" }}\n");
        let config = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{yaml}\n{e:?}"));
        compile(&config)
    };
    let intro = of("%[ssl_fc_sni]", true).unwrap();
    assert!(intro.asks());
    let named = |sni: &[u8]| {
        let known = TestCtx { sni: Some(sni.to_vec()), ..over_tls() };
        let said = intro.announce(Some(ANN()), Some(&known as &dyn Ctx));
        said.map(|said| (said.header().len(), said.name().unwrap().to_str().into_owned()))
    };
    assert_eq!(named(b"A.Test"), Some((0, "a.test".into())));
    // What cannot be a name leaves the server's own one, and so does nobody's request.
    assert_eq!([named(b""), named(b"a b"), named(b"\xff")], [None, None, None]);
    assert_eq!(intro.announce(None, None), None);

    assert!(!of("a.test", true).unwrap().asks() && !of("%[ssl_fc_sni]", false).unwrap().asks());
    let e = of("%[no_such_fetch]", true).unwrap_err();
    assert!(e.contains("backend_tls.sni") && e.contains("no_such_fetch"), "{e}");
}
