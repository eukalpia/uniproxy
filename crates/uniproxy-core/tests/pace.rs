//! Bandwidth limits on TCP: how long bytes take, who shares, and who is not blamed for the wait.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream as StdStream};
use std::rc::Rc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use uniproxy_acl::cond::AclSet;
use uniproxy_config::model::RuleText;
use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{Algo, Pool};
use uniproxy_core::meter::Meter;
use uniproxy_core::pace::{self, Pace, Way};
use uniproxy_core::tcp::{TcpProxyConfig, serve};
use uniproxy_core::tcp_rules::TcpRules;
use uniproxy_rt::{self as rt, LocalAccept, TcpListener};
use uniproxy_rules::Bandwidth;

const MS: Duration = Duration::from_millis(1);

/// The limits of `yaml`, with everything a listener needs to follow them.
fn acls(limits: &str) -> AclSet {
    let yaml = format!("bandwidth:\n{limits}tcp: [{{ listen: \":2000\", to: \"127.0.0.1:1\" }}]\n");
    let config = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{e:?}"));
    let acls = AclSet::new();
    let limits = pace::limits(&config.bandwidth, &acls).unwrap();
    acls.with_bandwidth(limits)
}

/// A server that sends `answer` to each client, and then reads until the client is done.
fn server(answer: usize) -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            thread::spawn(move || {
                let _ = s.write_all(&vec![b'x'; answer]);
                let _ = s.read_to_end(&mut Vec::new());
            });
        }
    });
    addr
}

/// A listener in front of `server` with these `content` rules.
fn listener(server: SocketAddr, limits: &str, rules: &[&str], idle: Duration) -> SocketAddr {
    listener_with(server, limits, rules, &[], idle)
}

/// As [`listener`], and with these `tcp-response` lines (`content ...`) too.
fn listener_with(server: SocketAddr, limits: &str, rules: &[&str], response: &[&str], idle: Duration) -> SocketAddr {
    let texts: Vec<RuleText> = rules.iter().map(|r| RuleText { text: (*r).into(), file: "t".into(), line: 1, col: 1 }).collect();
    let answers: Vec<RuleText> = response.iter().map(|r| RuleText { text: (*r).into(), file: "t".into(), line: 2, col: 1 }).collect();
    let cfg = TcpProxyConfig {
            stick: None,
        connect_timeout: Duration::from_secs(2),
        queue_timeout: Duration::from_secs(2),
        patience: idle.into(),
        retries: 0,
        abort_on_close: false,
        accept_proxy: false.into(),
        tls: None,
        gate: Gate::new("t", 100, Global::new(100)),
        proxy_header_timeout: Duration::from_secs(1),
        rules: TcpRules::compile_full(&[], &texts, &answers, acls(limits), None, None).unwrap().map(Arc::new),
    };
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let pool = Pool::new(vec![(server, 1, false)], Algo::RoundRobin);
    rt::spawn(serve(LocalAccept::Own(l), pool.picker(0), Rc::new(cfg), Meter::default(), None));
    addr
}

/// Runs a client while the runtime serves it.
async fn on_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let h = thread::spawn(f);
    while !h.is_finished() {
        rt::sleep(2 * MS).await;
    }
    h.join().unwrap()
}

/// Sends `up` bytes, reads `down`, and says how long both took.
fn exchange(addr: SocketAddr, up: usize, down: usize) -> Duration {
    let began = Instant::now();
    let mut c = StdStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    c.write_all(&vec![b'u'; up]).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut got = Vec::new();
    c.read_to_end(&mut got).unwrap();
    assert_eq!(got.len(), down);
    began.elapsed()
}

#[test]
fn a_download_takes_as_long_as_its_limit_says() {
    rt::block_on(async {
        let addr = listener(server(200_000), "  d: { download: 512000b/s }\n", &["content set-bandwidth-limit d"], Duration::from_secs(5));
        let took = on_thread(move || exchange(addr, 0, 200_000)).await;
        // 390 ms, less the first piece and what a delay may be caught up by.
        assert!(took > 300 * MS && took < 3_000 * MS, "{took:?}");
    });
}

/// A `tcp-response` rule limits the download from the first bytes of the server on.
#[test]
fn a_tcp_response_rule_limits_the_download_it_has_read() {
    rt::block_on(async {
        let addr = listener_with(server(200_000), "  d: { download: 512000b/s }\n", &[], &["content set-bandwidth-limit d"], Duration::from_secs(5));
        let took = on_thread(move || exchange(addr, 0, 200_000)).await;
        assert!(took > 300 * MS && took < 3_000 * MS, "{took:?}");
    });
}

#[test]
fn an_upload_is_limited_with_what_the_rules_have_read_of_it() {
    rt::block_on(async {
        let rules = ["inspect-delay 5s", "content set-bandwidth-limit u if { req.len gt 1000 }"];
        let addr = listener(server(0), "  u: { upload: 512000b/s }\n", &rules, Duration::from_secs(5));
        let took = on_thread(move || exchange(addr, 200_000, 0)).await;
        assert!(took > 280 * MS && took < 3_000 * MS, "{took:?}");
    });
}

#[test]
fn clients_with_one_key_share_and_others_go_at_once() {
    rt::block_on(async {
        // The first byte is the key.
        let rules = ["inspect-delay 5s", "content set-bandwidth-limit d"];
        let addr = listener(server(100_000), "  d: { download: 512000b/s, per: \"req.payload(0,1)\" }\n", &rules, Duration::from_secs(5));
        let ask = move |key: &'static [u8]| {
            thread::spawn(move || {
                let began = Instant::now();
                let mut c = StdStream::connect(addr).unwrap();
                c.write_all(key).unwrap();
                c.read_exact(&mut vec![0; 100_000]).unwrap();
                began.elapsed()
            })
        };
        let [a, b, other] = on_thread(move || [ask(b"a"), ask(b"a"), ask(b"b")].map(|h| h.join().unwrap())).await;
        // 200 000 bytes together: 390 ms; alone it is half of that.
        assert!(a.max(b) > 300 * MS, "{a:?} {b:?}");
        assert!(other < a.max(b), "{other:?} is not under the limit of {a:?} and {b:?}");
    });
}

#[test]
fn a_wait_for_the_turn_is_nobodys_silence() {
    rt::block_on(async {
        // A piece of 1000 bytes every 400 ms, and an end that is silent for 250 ms is given up.
        let limits = "  d: { download: 2500b/s, min_size: 1000b }\n";
        let addr = listener(server(3_000), limits, &["content set-bandwidth-limit d"], 250 * MS);
        let took = on_thread(move || {
            // The client has not ended its side: the server could still hear from it.
            let (mut c, began) = (StdStream::connect(addr).unwrap(), Instant::now());
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            c.read_exact(&mut [0; 3_000]).unwrap();
            began.elapsed()
        })
        .await;
        assert!(took > 600 * MS, "{took:?}");
    });
}

fn asked(acls: &AclSet, name: &str) -> Bandwidth {
    let limit = acls.bandwidth().get(name).unwrap().clone();
    Bandwidth { rate: limit.rate(), limit, key: b"k".to_vec() }
}

#[test]
fn the_slowest_of_several_limits_counts() {
    rt::block_on(async {
        let acls = acls("  slow: { download: 100000b/s, min_size: 1b }\n  fast: { download: 1000000b/s, min_size: 1b }\n  up: { upload: 1b/h }\n");
        let pace = Pace::of(&["fast", "slow", "up"].map(|n| asked(&acls, n)));
        assert!(pace.limits(Way::Down) && pace.limits(Way::Up));
        let (began, mut left) = (Instant::now(), 20_000);
        while left > 0 {
            let n = pace.some(Way::Down, left, |_| {}).await;
            assert!(n <= 2_000);
            left -= n;
        }
        // The first 2000 go at once.
        assert!(began.elapsed() >= 120 * MS, "{:?}", began.elapsed());
        assert_eq!(Pace::default().some(Way::Down, 12_345, |_| {}).await, 12_345);
    });
}

#[test]
fn a_stream_that_ends_while_it_waits_leaves_its_turn_to_others() {
    rt::block_on(async {
        let acls = acls("  d: { download: 1000b/s, min_size: 1b, per: src }\n");
        let (a, b) = (Pace::of(&[asked(&acls, "d")]), Pace::of(&[asked(&acls, "d")]));
        a.turn(Way::Down, 100, |_| {}).await;
        for _ in 0..50 {
            // Each of them would take ten seconds.
            assert!(rt::timeout(MS, a.turn(Way::Down, 10_000, |_| {})).await.is_err());
        }
        let began = Instant::now();
        b.turn(Way::Down, 1, |_| {}).await;
        assert!(began.elapsed() < 2_000 * MS, "{:?}", began.elapsed());
    });
}

#[test]
fn a_key_that_is_no_expression_is_told_of_with_its_place() {
    let yaml = "bandwidth:\n  x: { download: 1m/s, per: sorce }\ntcp: [{ listen: \":2000\", to: \"127.0.0.1:1\" }]\n";
    let config = uniproxy_config::from_yaml(yaml, "t.yaml").unwrap();
    let e = pace::limits(&config.bandwidth, &AclSet::new()).unwrap_err();
    assert!(e.starts_with("t.yaml:2: bandwidth x: per: "), "{e}");
}
