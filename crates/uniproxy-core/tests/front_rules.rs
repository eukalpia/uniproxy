//! Rules that turn a client away, and those that say who it is, on a TCP listener.

use std::cell::RefCell;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use uniproxy_acl::cond::AclSet;
use uniproxy_acl::fact::Fact;
use uniproxy_acl::sample::Sample;
use uniproxy_config::model::RuleText;
use uniproxy_core::client_ctx::{Around, ClientCtx, Wire};
use uniproxy_core::front_rules::{FrontRules, Guest};
use uniproxy_core::greeting::Ends;
use uniproxy_core::tcp::{SendProxy, TcpProxyConfig};
use uniproxy_rt as rt;
use uniproxy_rules::spoe::{CompiledSpoeEngine, CompiledSpoeGroup, CompiledSpoeMessage, SpoeRegistry};
use uniproxy_rules::{AgentOutcome, Answer, Edits, Priority, Vars};
use uniproxy_spoe::{Action, Data, Scope};

use crate::tcp::{announcing_proxy, cfg, client, expect_header, recording_backend, rules};

/// What a client gets that sends `hello` to a listener with these rules, and what the servers got.
fn visit(texts: &'static [&'static str], hello: &'static [u8]) -> (std::io::Result<Vec<u8>>, Vec<Vec<u8>>) {
    rt::block_on(async move {
        let log = Rc::new(RefCell::new(Vec::new()));
        let p = announcing_proxy(recording_backend(log.clone()), SendProxy::V2, TcpProxyConfig { rules: rules(texts), ..cfg() });
        let got = client(move || {
            let mut s = TcpStream::connect(p)?;
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            // It fails if the proxy was faster. A reset is told only once, here or by the read.
            if let Err(e) = s.write_all(hello)
                && e.kind() == ErrorKind::ConnectionReset
            {
                return Err(e);
            }
            let _ = s.shutdown(Shutdown::Write);
            let mut got = Vec::new();
            s.read_to_end(&mut got).map(|_| got)
        })
        .await;
        (got, log.take())
    })
}

/// A reset leaves nothing behind here, where an orderly end would wait for the client.
#[test]
fn a_client_that_is_turned_away_gets_a_reset_whichever_rule_does_it() {
    let lists: [&'static [&'static str]; 4] = [
        &["connection reject"],
        &["session reject"],
        &["content reject"],
        &["inspect-delay 5s", "content reject if { req.len ge 5 }"],
    ];
    for texts in lists {
        let (got, servers) = visit(texts, b"hello");
        assert!(servers.is_empty(), "{texts:?}");
        match got {
            Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset, "{texts:?}"),
            // Other systems cannot break off a connection at once.
            Ok(got) => assert!(got.is_empty() && !cfg!(target_os = "linux"), "{texts:?}: {got:?}"),
        }
    }
}

#[test]
fn a_client_that_is_dropped_never_gets_an_answer() {
    let lists: [&'static [&'static str]; 3] = [&["connection silent-drop"], &["session silent-drop rst-ttl 2"], &["content silent-drop"]];
    for texts in lists {
        let (got, servers) = visit(texts, b"hello");
        assert!(servers.is_empty() && got.unwrap_or_default().is_empty(), "{texts:?}");
    }
}

#[test]
fn the_server_is_told_of_the_addresses_that_the_rules_have_set() {
    let texts = &[
        "connection set-src str(192.0.2.1)",
        "session set-src-port int(1111) if { src 192.0.2.1 }",
        "content set-dst str(198.51.100.8)",
        "content set-dst-port dst_port,mul(0),add(99)",
        "content set-src str(192.0.2.3) if { src 192.0.2.1 } { src_port 1111 }",
    ];
    let (got, servers) = visit(texts, b"hello");
    assert_eq!(got.unwrap(), b"ok");
    let (head, rest) = expect_header(&servers[0]);
    assert_eq!((head.src, head.dst), ("192.0.2.3:1111".parse().unwrap(), "198.51.100.8:99".parse().unwrap()));
    assert_eq!(rest, b"hello");
}

#[test]
fn a_rule_expects_a_proxy_header_of_some_clients() {
    const HELLO: &[u8] = b"PROXY TCP4 203.0.113.7 198.51.100.1 4242 443\r\nhello";
    let (_, servers) = visit(&["connection expect-proxy layer4 if { src 127.0.0.1 }", "session set-src-port int(5) if { src 203.0.113.7 }"], HELLO);
    let (head, rest) = expect_header(&servers[0]);
    assert_eq!((head.src, rest.as_slice()), ("203.0.113.7:5".parse().unwrap(), &b"hello"[..]));
    // The others send what they want.
    let (_, servers) = visit(&["connection expect-proxy layer4 if { src 192.0.2.1 }"], HELLO);
    assert_eq!(expect_header(&servers[0]).1, HELLO);
}

/// The type of service is set on the socket of the client, which goes on as if nothing had been.
#[test]
fn a_rule_on_the_packets_does_not_disturb_the_client() {
    let (got, servers) = visit(&["connection set-fc-tos 0x20", "content set-fc-tos 0x48"], b"hello");
    assert_eq!((got.unwrap().as_slice(), servers.len()), (&b"ok"[..], 1));
}

/// Nothing is there but the client.
struct Nowhere;

impl Around for Nowhere {
    fn counter(&self, _: &str, _: Option<&str>) -> Option<i64> {
        None
    }
    fn fact(&self, _: Fact) -> Option<Sample<'_>> {
        None
    }
}

/// Where a rule moves a client, it is known by the address of IPv4, however that is written.
#[test]
fn a_client_that_is_moved_has_one_address() {
    let line = |text: &str| RuleText { text: text.into(), file: "t.yaml".into(), line: 1, col: 1 };
    let lines = ["connection set-src str(::ffff:192.0.2.7)", "connection set-dst str(::ffff:198.51.100.8)"].map(line);
    let front = FrontRules::compile(&[], &lines, &[], AclSet::new()).unwrap().unwrap();
    let mut guest = Guest::new(Ends { client: "10.0.0.1:5".parse().unwrap(), local: "10.0.0.2:80".parse().ok() }, None);
    front.on_connection(&Nowhere, Wire::Datagram, &mut guest).unwrap();
    assert_eq!(guest.ends, Ends { client: "192.0.2.7:5".parse().unwrap(), local: "198.51.100.8:80".parse().ok() });
}

/// The requests of a client are streams of their own. What an agent says of a stream is for the rules on
/// the session that come after it, and does not stay with the connection.
#[test]
fn a_session_of_requests_keeps_what_an_agent_says_of_the_session_alone() {
    let engine = CompiledSpoeEngine {
        name: "waf".into(),
        var_prefix: "waf".into(),
        max_frame_size: 16_380,
        continue_on_error: true,
        force_set_var: true,
        set_on_error: None,
        set_process_time: Some("took".into()),
        set_total_time: None,
        register_var_names: Default::default(),
        known_vars: Default::default(),
        messages: vec![CompiledSpoeMessage { name: "who".into(), event: None, cond: None, args: Vec::new() }],
        groups: vec![CompiledSpoeGroup { name: "g".into(), messages: vec![0] }],
    };
    let mut registry = SpoeRegistry::new();
    registry.insert(Arc::new(engine));
    let line = |text: &str| RuleText { text: text.into(), file: "t.yaml".into(), line: 1, col: 1 };
    let lines = ["session send-spoe-group waf g", "session reject if { var(txn.waf.bad) -m bool }"].map(line);
    let mut front = FrontRules::compile(&[], &lines, &[], AclSet::new()).unwrap().unwrap();
    front.bind_spoe(&registry).unwrap();
    for bad in [false, true] {
        let vars = Vars::default();
        let ends = Ends { client: "192.0.2.1:1".parse().unwrap(), local: None };
        let ctx = ClientCtx {
            around: &Nowhere,
            ends,
            wire: Wire::Datagram,
            tls: None,
            announced: None,
            vars: &vars,
            stick: None,
            payload: None,
            response: None,
            may_change: false,
            spoe: None,
            priority: Priority::default(),
        };
        let mut edits = Edits::default();
        front.step_session(&ctx, &mut edits).unwrap();
        let question = edits.wanted().cloned().expect("the agent is asked");
        let set = |scope, name: &str, value| Action::SetVar { scope, name: name.into(), value: Data::Bool(value) };
        let actions = vec![set(Scope::Txn, "bad", bad), set(Scope::Req, "one", true), set(Scope::Res, "two", true), set(Scope::Sess, "known", true)];
        edits.learn(question, Answer::Agent { outcome: AgentOutcome::Actions(actions), process_ms: 5 });
        assert_eq!(front.step_session(&ctx, &mut edits).is_err(), bad, "the rule after it knows");
        assert_eq!(edits.vars().map(|(name, _)| name).collect::<Vec<_>>(), ["sess.waf.known"]);
    }
}
