//! Health-check timing, init-state, HTTP expect rules, tcp-check sequences and the protocol
//! kinds (redis, smtp), against real local TCP fakes.

use uniproxy_acl::cond::AclSet;
use uniproxy_core::health::Fmt;
use crate::support::check_all;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use proptest::prelude::*;
use uniproxy_buf::Buf;
use uniproxy_config::model::{AgentCheck, ExpectOpts, HttpRule, HttpTest, InitState, ObserveMode, OnError, Pattern, PatternHow};
use uniproxy_core::health::{Begun, CheckParams, Checks, HttpProbe, Probe, Want, failure_line, http_expect_ok, next_interval, step_state, success_line};
use uniproxy_core::lb::{Addrs, AdminState, Algo, Pool, RUNNING, STARTING, STOPPED, Saved, Server, ServerSpec};
use uniproxy_rt::{self as rt, TcpListener};

fn base(every_ms: u64, probe: Probe) -> CheckParams {
    CheckParams {
        port: None,
        addr: None,
        tls: None,
        send_proxy: None,
        socks4: None,
        own_tls: None,
        every: Duration::from_millis(every_ms),
        timeout: Duration::from_millis(200),
        rise: 2,
        fall: 3,
        fastinter: None,
        downinter: None,
        init_state: InitState::FullyUp,
        log_checks: false,
        probe,
        agent: None,
        sni: None,
        observe: None,
        error_limit: 10,
        on_error: OnError::FailCheck,
        links: Vec::new(),
        comment: None,
        alpn: Arc::default(),
        port_expr: None,
        reuse: false,
        backend: None,
    }
}

/// An address where nothing listens: the system gives port 1 to nobody, not to a test that runs at
/// the same time either.
fn dead_addr() -> SocketAddr {
    ([127, 0, 0, 1], 1).into()
}

/// Polls `cond` every 5 ms until it holds or `limit` passes; returns the elapsed time.
async fn wait_for(limit: Duration, cond: impl Fn() -> bool) -> Option<Duration> {
    let t = Instant::now();
    while t.elapsed() < limit {
        if cond() {
            return Some(t.elapsed());
        }
        rt::sleep(Duration::from_millis(5)).await;
    }
    None
}

/// Serves each accepted connection with `f`, which gets the stream and runs on the runtime.
fn serve<F, Fut>(f: F) -> SocketAddr
where
    F: Fn(uniproxy_rt::TcpStream) -> Fut + 'static,
    Fut: std::future::Future<Output = ()> + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = l.local_addr().unwrap();
    let f = Arc::new(f);
    rt::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let f = f.clone();
            rt::spawn(async move { f(s).await });
        }
    });
    addr
}

/// Replies to any request with `raw` once the first read returns.
fn canned(raw: &'static [u8]) -> SocketAddr {
    serve(move |s| async move {
        let (r, _) = s.recv(rt::buf_pool().get()).await;
        if matches!(r, Ok(n) if n > 0) {
            let _ = s.send_all(Buf::from_vec(raw.to_vec())).await;
        }
    })
}

fn http_with(rules: Vec<HttpRule>, disable_on_404: bool) -> Probe {
    Probe::Http(Arc::new(HttpProbe::new("/", &rules, disable_on_404)))
}

fn rule(negate: bool, test: HttpTest) -> HttpRule {
    HttpRule { negate, test, comment: None, opts: ExpectOpts::default() }
}

// ---------------------------------------------------------------- timing

#[test]
fn fastinter_speeds_up_checks_while_a_transition_is_pending() {
    rt::block_on(async {
        // every 2 s would need several seconds to pull a server down; fastinter 20 ms does it.
        let mut p = base(2000, Probe::Connect);
        p.fastinter = Some(Duration::from_millis(20));
        let pool = Pool::new(vec![(dead_addr(), 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        let s = pool.clone();
        wait_for(Duration::from_secs(1), move || !s.servers()[0].is_up()).await.expect("fastinter not used");
    });
}

#[test]
fn without_fastinter_the_interval_is_every() {
    rt::block_on(async {
        let pool = Pool::new(vec![(dead_addr(), 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, base(2000, Probe::Connect)));
        assert!(wait_for(Duration::from_millis(400), move || !pool.servers()[0].is_up()).await.is_none());
    });
}

#[test]
fn downinter_slows_checks_of_a_down_server() {
    rt::block_on(async {
        // A TCP peer that closes at once: the HTTP check always fails. every 10 ms, downinter 400 ms.
        let accepts = Arc::new(AtomicUsize::new(0));
        let a = accepts.clone();
        let l = TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = l.local_addr().unwrap();
        rt::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                a.fetch_add(1, Ordering::SeqCst);
                drop(s);
            }
        });
        let mut p = base(10, http_with(vec![], false));
        p.downinter = Some(Duration::from_millis(400));
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        let s = pool.clone();
        wait_for(Duration::from_secs(1), move || !s.servers()[0].is_up()).await.expect("never down");
        let before = accepts.load(Ordering::SeqCst);
        rt::sleep(Duration::from_millis(1000)).await;
        let during = accepts.load(Ordering::SeqCst) - before;
        assert!(during <= 4, "downinter ignored: {during} checks in 1 s while DOWN");
    });
}

/// The listeners do not wait for the event loop that runs the checks.
#[test]
fn servers_have_their_first_state_before_any_check_runs() {
    let mut p = base(10, Probe::Connect);
    p.init_state = InitState::FullyDown;
    let pool = Pool::new(vec![(dead_addr(), 1, false)], Algo::RoundRobin);
    assert!(pool.servers()[0].is_up(), "one that nobody checks is up");
    let _begun = Begun::of(pool.clone(), Checks::alike(p, 1));
    assert!(!pool.servers()[0].is_up());
}

#[test]
fn init_state_fully_down_starts_down_and_needs_rise_successes() {
    rt::block_on(async {
        let addr = serve(|s| async move {
            let _ = s.recv(rt::buf_pool().get()).await;
        });
        let mut p = base(300, Probe::Connect);
        p.init_state = InitState::FullyDown;
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        rt::sleep(Duration::from_millis(100)).await;
        assert!(!pool.servers()[0].is_up(), "fully-down must start down");
        let s = pool.clone();
        wait_for(Duration::from_secs(3), move || s.servers()[0].is_up()).await.expect("never came up");
    });
}

#[test]
fn init_state_up_goes_down_on_the_first_failure() {
    rt::block_on(async {
        let mut p = base(2000, Probe::Connect);
        p.init_state = InitState::Up;
        let pool = Pool::new(vec![(dead_addr(), 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        let s = pool.clone();
        wait_for(Duration::from_millis(300), move || !s.servers()[0].is_up()).await.expect("init-state up: one failure is enough");
    });
}

#[test]
fn init_state_fully_up_needs_all_fall_failures() {
    rt::block_on(async {
        let pool = Pool::new(vec![(dead_addr(), 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, base(2000, Probe::Connect)));
        assert!(wait_for(Duration::from_millis(300), move || !pool.servers()[0].is_up()).await.is_none());
    });
}

#[test]
fn state_machine_matches_haproxy_counter() {
    // rise 2, fall 3: full = 4. UP at 4: three failures flip it (4,3,2 -> 1 < 2).
    assert_eq!(step_state(true, 4, 2, 3, false), (true, 3, false));
    assert_eq!(step_state(true, 3, 2, 3, false), (true, 2, false));
    assert_eq!(step_state(true, 2, 2, 3, false), (false, 0, true));
    // DOWN at 0: two successes bring it back to UP at full.
    assert_eq!(step_state(false, 0, 2, 3, true), (false, 1, false));
    assert_eq!(step_state(false, 1, 2, 3, true), (true, 4, true));
    // Failures count in a row only: a success in between makes it full again.
    assert_eq!(step_state(true, 2, 2, 3, true), (true, 4, false));
    // Successes saturate at full, failures at 0.
    assert_eq!(step_state(true, 4, 2, 3, true), (true, 4, false));
    assert_eq!(step_state(false, 0, 2, 3, false), (false, 0, false));
}

#[test]
fn interval_follows_stability_and_state() {
    let mut p = base(5000, Probe::Connect);
    p.fastinter = Some(Duration::from_millis(100));
    p.downinter = Some(Duration::from_millis(800));
    assert_eq!(next_interval(&p, true, 4), Duration::from_millis(5000), "stable UP: every");
    assert_eq!(next_interval(&p, true, 3), Duration::from_millis(100), "transition pending: fastinter");
    assert_eq!(next_interval(&p, false, 0), Duration::from_millis(800), "DOWN at 0: downinter");
    assert_eq!(next_interval(&p, false, 1), Duration::from_millis(100), "DOWN, recovering: fastinter");
}

// ---------------------------------------------------------------- log lines

#[test]
fn log_lines_use_haproxy_wording() {
    let addr: SocketAddr = "10.0.0.5:8080".parse().unwrap();
    assert_eq!(
        failure_line(&addr.to_string(), "Layer4 connection problem", Duration::from_millis(3), 1, 2, 3),
        "Health check for server 10.0.0.5:8080 failed, reason: Layer4 connection problem, check duration: 3ms, status: 1/2 DOWN"
    );
    assert_eq!(
        failure_line(&addr.to_string(), "Layer7 timeout", Duration::from_millis(200), 3, 2, 3),
        "Health check for server 10.0.0.5:8080 failed, reason: Layer7 timeout, check duration: 200ms, status: 2/3 UP"
    );
    assert_eq!(
        success_line(&addr.to_string(), Duration::from_millis(1), 2, 2, 3),
        "Health check for server 10.0.0.5:8080 succeeded, reason: passed, check duration: 1ms, status: 1/3 UP"
    );
}

// ---------------------------------------------------------------- HTTP expect

#[test]
fn http_expect_string_and_negation_on_the_body() {
    let p = HttpProbe::new("/", &[rule(false, HttpTest::String(b"ready".to_vec())), rule(true, HttpTest::String(b"down".to_vec()))], false);
    assert!(http_expect_ok(&p, 200, &[], b"status: ready"));
    assert!(!http_expect_ok(&p, 200, &[], b"status: ready, down"), "negated string present");
    assert!(!http_expect_ok(&p, 200, &[], b"status: other"), "string absent");
}

#[test]
fn http_expect_status_list_and_rstatus() {
    let p = HttpProbe::new("/", &[rule(false, HttpTest::Status(vec![(200, 299)]))], false);
    assert!(http_expect_ok(&p, 204, &[], b""));
    assert!(!http_expect_ok(&p, 301, &[], b""), "status rules replace the 2xx/3xx default");
    let p = HttpProbe::new("/", &[rule(false, HttpTest::RStatus("^30[12]$".into()))], false);
    assert!(http_expect_ok(&p, 302, &[], b""));
    assert!(!http_expect_ok(&p, 304, &[], b""));
}

#[test]
fn http_expect_header_with_and_without_value() {
    let headers = vec![("x-up".to_string(), "yes".to_string())];
    let p = HttpProbe::new("/", &[rule(false, HttpTest::Header { name: Pattern::is("x-up"), value: Some(Pattern::is("yes")), whole: false })], false);
    assert!(http_expect_ok(&p, 200, &headers, b""));
    let p = HttpProbe::new("/", &[rule(false, HttpTest::Header { name: Pattern::is("x-up"), value: Some(Pattern::is("no")), whole: false })], false);
    assert!(!http_expect_ok(&p, 200, &headers, b""));
    let p = HttpProbe::new("/", &[rule(false, HttpTest::Header { name: Pattern::is("x-missing"), value: None, whole: false })], false);
    assert!(!http_expect_ok(&p, 200, &headers, b""));
}

#[test]
fn a_header_is_compared_in_the_way_asked_and_by_the_values_of_its_list() {
    let headers = vec![("x-state".to_string(), "Up, 3 of 4".to_string())];
    let holds = |name: Pattern, value: Option<Pattern>, whole| {
        http_expect_ok(&HttpProbe::new("/", &[rule(false, HttpTest::Header { name, value, whole })], false), 200, &headers, b"")
    };
    let like = |how, text: &str| Pattern { how, text: text.into() };
    // The name in any case, the value in its own.
    assert!(holds(Pattern::is("X-State"), Some(Pattern::is("Up")), false));
    assert!(!holds(Pattern::is("X-State"), Some(Pattern::is("up")), false));
    for name in [like(PatternHow::Begins, "X-"), like(PatternHow::Ends, "State"), like(PatternHow::Contains, "-S"), like(PatternHow::Regex, "^X-S")] {
        assert!(holds(name.clone(), None, false), "{name:?}");
    }
    assert!(!holds(like(PatternHow::Begins, "state"), None, false));
    for value in [like(PatternHow::Begins, "3"), like(PatternHow::Ends, "Up"), like(PatternHow::Contains, " of "), like(PatternHow::Regex, "^[0-9] of")] {
        assert!(holds(Pattern::is("x-state"), Some(value.clone()), false), "{value:?}");
        let whole = matches!(value.how, PatternHow::Contains);
        assert_eq!(holds(Pattern::is("x-state"), Some(value.clone()), true), whole, "{value:?} of the whole line");
    }
    assert!(holds(Pattern::is("x-state"), Some(Pattern::is("Up, 3 of 4")), true));
}

#[test]
fn http_expect_default_is_two_xx_or_three_xx() {
    let p = HttpProbe::new("/", &[], false);
    assert!(http_expect_ok(&p, 200, &[], b""));
    assert!(http_expect_ok(&p, 302, &[], b""));
    assert!(!http_expect_ok(&p, 404, &[], b""));
    assert!(!http_expect_ok(&p, 500, &[], b""));
}

#[test]
fn http_check_reads_the_body_for_string_rules_over_the_wire() {
    rt::block_on(async {
        let ok = canned(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nstatus=up\n");
        let bad = canned(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nstatus=no\n");
        let probe = http_with(vec![rule(false, HttpTest::String(b"status=up".to_vec()))], false);
        let pool = Pool::new(vec![(ok, 1, false), (bad, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, base(20, probe)));
        let s = pool.clone();
        wait_for(Duration::from_secs(2), move || !s.servers()[1].is_up()).await.expect("body without the string must fail");
        assert!(pool.servers()[0].is_up());
    });
}

#[test]
fn http_check_sends_its_method_host_and_headers() {
    rt::block_on(async {
        // Answers 200 only to the request the probe is configured to send.
        let fake = serve(|s| async move {
            let (r, buf) = s.recv(rt::buf_pool().get()).await;
            let req = match r {
                Ok(n) if n > 0 => String::from_utf8_lossy(&buf.as_slice()[..n]).to_string(),
                _ => return,
            };
            let ok = req.starts_with("HEAD /probe ") && req.contains("host: svc.test\r\n") && req.contains("x-probe: yes\r\n");
            let status = if ok { "200 OK" } else { "400 Bad" };
            let _ = s.send_all(Buf::from_vec(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").into_bytes())).await;
        });
        let mut http = HttpProbe::new("/probe", &[], false);
        http.method = "HEAD".into();
        http.host = Some(Fmt::compile("%[str(svc)].test", &AclSet::new()).unwrap());
        http.headers = vec![("x-probe".into(), Fmt::compile("yes", &AclSet::new()).unwrap())];
        let pool = Pool::new(vec![(fake, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, base(20, Probe::Http(Arc::new(http)))));
        rt::sleep(Duration::from_millis(300)).await;
        assert!(pool.servers()[0].is_up(), "the probe must send HEAD /probe with the Host and header");
        // Wrong status line from the fake proves the check reads the reply it asked for.
        assert!(pool.servers()[0].admin_state() == AdminState::Ready);
    });
}

/// Answers 200, or 404 while the flag is set.
fn leaves_when(leaving: &Arc<AtomicBool>) -> SocketAddr {
    let leaving = leaving.clone();
    serve(move |s| {
        let leaving = leaving.clone();
        async move {
            let _ = s.recv(rt::buf_pool().get()).await;
            let status = if leaving.load(Ordering::SeqCst) { "404 Not Found" } else { "200 OK" };
            let _ = s.send_all(Buf::from_vec(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").into_bytes())).await;
        }
    })
}

/// It is up and gets no new clients until the check passes again. That is another thing than the drain
/// of the operator: neither ends the other.
#[test]
fn disable_on_404_drains_the_server_and_recovers_when_the_check_passes_again() {
    rt::block_on(async {
        let leaving = Arc::new(AtomicBool::new(true));
        let pool = Pool::new(vec![(leaves_when(&leaving), 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, base(5, http_with(vec![], true))));
        let s = pool.servers()[0].clone();
        let becomes = async |what: &str, state: (bool, AdminState)| {
            let got = || (s.is_stopping(), s.admin_state());
            wait_for(Duration::from_secs(2), || got() == state).await.unwrap_or_else(|| panic!("{what}: {:?}", got()));
        };
        becomes("after a 404", (true, AdminState::Ready)).await;
        assert!(s.is_up() && s.takes_its_own() && !s.usable());
        s.set_admin_state(AdminState::Drain);
        leaving.store(false, Ordering::SeqCst);
        becomes("after a 200", (false, AdminState::Drain)).await;
        assert!(!s.usable(), "the operator's drain stays");
        s.set_admin_state(AdminState::Ready);
        assert!(s.usable());
    });
}

/// What the state file keeps of `s`, as `show servers state` writes it.
fn saved(s: &Server) -> Saved {
    Saved {
        op_state: s.op_state(),
        admin_state: s.admin_bits(),
        uweight: s.weight(),
        iweight: s.initial_weight,
        since_change: 0,
        check_status: s.check_status(),
        check_result: s.check_result(),
        check_health: s.check_health(),
        check_state: 6,
        agent_state: 0,
        agent_down: false,
        addr: None,
        port: 0,
    }
}

/// A server that answers 404 while the configuration is loaded again is not lost for good: the next 200
/// brings it back, in the new process too.
#[test]
fn a_server_that_a_404_has_drained_comes_back_after_a_reload() {
    rt::block_on(async {
        let leaving = Arc::new(AtomicBool::new(true));
        let addr = leaves_when(&leaving);
        for fall in [1, 3] {
            leaving.store(true, Ordering::SeqCst);
            let check = CheckParams { fall, ..base(5, http_with(vec![], true)) };
            let old = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
            rt::spawn(check_all(&old, check.clone()));
            let s = old.servers()[0].clone();
            wait_for(Duration::from_secs(2), || s.is_stopping()).await.expect("404 must drain");

            let new = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
            let s = new.servers()[0].clone();
            s.restore(&saved(&old.servers()[0]), Some((check.rise, check.fall)));
            assert!(s.is_up() && s.is_stopping(), "as it was");
            rt::spawn(check_all(&new, check));
            rt::sleep(Duration::from_millis(30)).await;
            assert!(s.is_up() && s.is_stopping(), "it still says 404");
            leaving.store(false, Ordering::SeqCst);
            wait_for(Duration::from_secs(2), || s.usable()).await.expect("a 200 must bring it back");
        }
    });
}

/// Until the name is known again: also of a server that is one of several of its name.
#[test]
fn a_restored_server_without_an_address_takes_the_one_it_had() {
    for (name, port) in [("app.test:8080", 8080), ("app.test:8080/2", 8080), ("_http._tcp.app.test/1", 9090)] {
        let spec = ServerSpec::new(Addrs::named(name, vec![]));
        let s = Pool::with_limits(vec![spec], Algo::RoundRobin).servers()[0].clone();
        assert!(!s.is_up(), "{name}: it has no address yet");
        s.restore(&Saved { addr: "192.0.2.5".parse().ok(), port: 9090, ..saved(&s) }, None);
        assert_eq!((s.is_up(), s.addr().inet()), (true, Some(SocketAddr::from(([192, 0, 2, 5], port)))), "{name}");
    }
}

/// The state file keeps how far a server is on its way down or up.
#[test]
fn a_restored_server_goes_on_from_its_counter() {
    let after = |found: &[bool]| {
        let s = Pool::new(vec![(dead_addr(), 1, false)], Algo::RoundRobin).servers()[0].clone();
        s.watch(2, 3, None, 0);
        let (up, health) = found.iter().fold((true, 4), |(up, health), &ok| {
            let (up, health, _) = step_state(up, health, 2, 3, ok);
            (up, health)
        });
        let new = Pool::new(vec![(dead_addr(), 1, false)], Algo::RoundRobin).servers()[0].clone();
        let op_state = match (up, health) {
            (true, _) => RUNNING,
            (false, 0) => STOPPED,
            (false, _) => STARTING,
        };
        new.restore(&Saved { op_state, check_health: health, ..saved(&s) }, Some((2, 3)));
        assert_eq!((new.is_up(), new.check_health(), new.op_state()), (up, health, op_state), "{found:?}");
    };
    after(&[]);
    after(&[false]);
    after(&[false, false]);
    after(&[false, false, false]);
    after(&[false, false, false, true]);
}

#[test]
fn garbage_reply_is_a_failed_check_not_a_panic() {
    rt::block_on(async {
        let garbage = canned(b"HTTP/2 nonsense\r\n\r\n");
        let pool = Pool::new(vec![(garbage, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, base(10, http_with(vec![], false))));
        let s = pool.clone();
        wait_for(Duration::from_secs(2), move || !s.servers()[0].is_up()).await.expect("garbage must fail the check");
    });
}

/// A head that ends past the head limit, in a second read, and a body that never ends: the check
/// reads what it needs and stops when its buffer is full, instead of reading until it times out.
#[test]
fn a_reply_whose_head_ends_near_the_buffer_limit_is_read_to_the_end_of_the_buffer() {
    rt::block_on(async {
        let addr = serve(|s| async move {
            let (r, _) = s.recv(rt::buf_pool().get()).await;
            if !matches!(r, Ok(n) if n > 0) {
                return;
            }
            let mut head = b"HTTP/1.1 200 OK\r\nx-pad: ".to_vec();
            head.resize(10_000, b'a');
            let _ = s.send_all(Buf::from_vec(head)).await;
            // Its own read on the other side: the head and the rest do not come in one piece.
            rt::sleep(Duration::from_millis(10)).await;
            let mut rest = vec![b'b'; 10_000];
            rest.extend_from_slice(b"\r\n\r\nstatus=up");
            if s.send_all(Buf::from_vec(rest)).await.0.is_err() {
                return;
            }
            loop {
                if s.send_all(Buf::from_vec(vec![b'z'; 8192])).await.0.is_err() {
                    return;
                }
                rt::sleep(Duration::from_millis(1)).await;
            }
        });
        let pool = Pool::new(vec![(addr, 1, false)], Algo::RoundRobin);
        let check = CheckParams { init_state: InitState::FullyDown, rise: 10, ..base(20, http_with(vec![rule(false, HttpTest::String(b"status=up".to_vec()))], false)) };
        rt::spawn(check_all(&pool, check));
        rt::sleep(Duration::from_millis(100)).await;
        assert!(!pool.servers()[0].is_up(), "fully-down must start down");
        let s = pool.clone();
        wait_for(Duration::from_secs(2), move || s.servers()[0].is_up())
            .await
            .expect("the body has the string: the check passes once its buffer is full");
    });
}

// ---------------------------------------------------------------- protocol kinds

#[test]
fn redis_check_passes_on_pong_and_fails_on_error() {
    rt::block_on(async {
        let redis = serve(|s| async move {
            let (r, _) = s.recv(rt::buf_pool().get()).await;
            if matches!(r, Ok(n) if n > 0) {
                let _ = s.send_all(Buf::from_vec(b"+PONG\r\n".to_vec())).await;
            }
        });
        let err = serve(|s| async move {
            let (r, _) = s.recv(rt::buf_pool().get()).await;
            if matches!(r, Ok(n) if n > 0) {
                let _ = s.send_all(Buf::from_vec(b"-LOADING\r\n".to_vec())).await;
            }
        });
        let redis_probe = Probe::Sequence(Arc::from(vec![
            uniproxy_core::health::Step::Send(b"*1\r\n$4\r\nPING\r\n".to_vec()),
            uniproxy_core::health::Step::Expect(Want::Bytes(b"+PONG\r\n".to_vec()), None, ExpectOpts::default()),
        ]));
        let pool = Pool::new(vec![(redis, 1, false), (err, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, base(20, redis_probe)));
        let s = pool.clone();
        wait_for(Duration::from_secs(2), move || !s.servers()[1].is_up()).await.expect("-LOADING must fail");
        assert!(pool.servers()[0].is_up());
    });
}

#[test]
fn smtp_check_needs_the_banner_and_a_two_xx_reply_to_helo() {
    rt::block_on(async {
        let good = serve(|s| async move {
            let _ = s.send_all(Buf::from_vec(b"220 mx ready\r\n".to_vec())).await;
            let _ = s.recv(rt::buf_pool().get()).await;
            let _ = s.send_all(Buf::from_vec(b"250 mx hello\r\n".to_vec())).await;
        });
        let bad_banner = serve(|s| async move {
            let _ = s.send_all(Buf::from_vec(b"554 go away\r\n".to_vec())).await;
        });
        let mut p = base(20, Probe::Sequence(Arc::from(vec![
            uniproxy_core::health::Step::Expect(Want::Regex(regex::bytes::Regex::new("^[0-9]{3}[ \r]").ok()), None, ExpectOpts::default()),
            uniproxy_core::health::Step::Send(b"HELO localhost\r\n".to_vec()),
            uniproxy_core::health::Step::Expect(Want::Regex(regex::bytes::Regex::new("^2[0-9]{2}[ \r]").ok()), None, ExpectOpts::default()),
        ])));
        p.timeout = Duration::from_millis(500);
        let pool = Pool::new(vec![(good, 1, false), (bad_banner, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        rt::sleep(Duration::from_millis(300)).await;
        assert!(pool.servers()[0].is_up(), "220 banner + 250 reply passes");
        // The 554 banner matches the 3-digit rule, then the HELO reply never comes: fails on timeout.
        let s = pool.clone();
        wait_for(Duration::from_secs(3), move || !s.servers()[1].is_up()).await.expect("no 2xx after HELO must fail");
    });
}

#[test]
fn tcp_sequence_expect_is_bounded_by_the_read_limit() {
    rt::block_on(async {
        // Endless data without the expected bytes: the check must give up, not buffer forever.
        let flood = serve(|s| async move {
            let chunk = vec![b'x'; 4096];
            for _ in 0..64 {
                if s.send_all(Buf::from_vec(chunk.clone())).await.0.is_err() {
                    return;
                }
            }
            rt::sleep(Duration::from_secs(5)).await;
        });
        let steps = Arc::from(vec![uniproxy_core::health::Step::Expect(Want::Bytes(b"+PONG".to_vec()), None, ExpectOpts::default())]);
        let mut p = base(20, Probe::Sequence(steps));
        p.timeout = Duration::from_secs(2);
        let pool = Pool::new(vec![(flood, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        let s = pool.clone();
        wait_for(Duration::from_secs(3), move || !s.servers()[0].is_up()).await.expect("flood must fail the check");
    });
}

// ---------------------------------------------------------------- agent

#[test]
fn agent_reply_sets_weight_maxconn_and_drain() {
    rt::block_on(async {
        let agent = serve(|s| async move {
            let _ = s.send_all(Buf::from_vec(b"50% maxconn:3 drain\n".to_vec())).await;
        });
        let live = serve(|s| async move {
            let _ = s.recv(rt::buf_pool().get()).await;
        });
        // The agent listens on its own port; the check connects to the server IP on that port.
        let agent_port = agent.port();
        let mut p = base(10_000, Probe::Connect);
        p.agent = Some(AgentCheck { addr: None, port: agent_port, inter: Duration::from_millis(50), send: None });
        let pool = Pool::new(vec![(live, 200, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        let s = pool.clone();
        wait_for(Duration::from_secs(2), move || s.servers()[0].admin_state() == AdminState::Drain).await.expect("agent not applied");
        let srv = &pool.servers()[0];
        assert_eq!(srv.weight(), 100, "50% of the configured 200");
        assert_eq!(srv.max_connections(), 3);
    });
}

/// `agent-send`: the agent hears the string as it is written, and its reply is to that.
#[test]
fn agent_send_goes_to_the_agent_as_soon_as_it_is_connected() {
    rt::block_on(async {
        let agent = serve(|s| async move {
            let mut got = Vec::new();
            while !got.ends_with(b"\n") {
                let (r, buf) = s.recv(rt::buf_pool().get()).await;
                if !matches!(r, Ok(n) if n > 0) {
                    return;
                }
                got.extend_from_slice(buf.as_slice());
            }
            if got == b"backend app\n" {
                let _ = s.send_all(Buf::from_vec(b"drain\n".to_vec())).await;
            }
        });
        let live = serve(|s| async move {
            let _ = s.recv(rt::buf_pool().get()).await;
        });
        let mut p = base(10_000, Probe::Connect);
        p.agent = Some(AgentCheck { addr: None, port: agent.port(), inter: Duration::from_millis(50), send: Some(b"backend app\n".to_vec()) });
        let pool = Pool::new(vec![(live, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        let s = pool.clone();
        wait_for(Duration::from_secs(2), move || s.servers()[0].admin_state() == AdminState::Drain).await.expect("the agent was not sent its string");
    });
}

/// `disable agent` starts no new agent check until `enable agent`.
#[test]
fn a_disabled_agent_is_not_asked_until_it_is_enabled() {
    rt::block_on(async {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let agent = serve(move |s| {
            count.fetch_add(1, Ordering::SeqCst);
            async move {
                let _ = s.send_all(Buf::from_vec(b"ready\n".to_vec())).await;
            }
        });
        let live = serve(|s| async move {
            let _ = s.recv(rt::buf_pool().get()).await;
        });
        let mut p = base(10_000, Probe::Connect);
        p.agent = Some(AgentCheck { addr: None, port: agent.port(), inter: Duration::from_millis(20), send: None });
        let pool = Pool::new(vec![(live, 1, false)], Algo::RoundRobin);
        pool.servers()[0].set_agent_enabled(false);
        rt::spawn(check_all(&pool, p));
        rt::sleep(Duration::from_millis(200)).await;
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        pool.servers()[0].set_agent_enabled(true);
        let asked = asked.clone();
        wait_for(Duration::from_secs(2), move || asked.load(Ordering::SeqCst) > 0).await.expect("an enabled agent is asked");
    });
}

// ---------------------------------------------------------------- passive health

#[test]
fn on_error_mark_down_takes_a_server_down_without_waiting_for_every() {
    rt::block_on(async {
        // every 2 s: only a queued passive action (not the next check) can flip it this fast.
        let mut p = base(2000, Probe::Connect);
        p.observe = Some(ObserveMode::Layer7);
        p.error_limit = 2;
        p.on_error = OnError::MarkDown;
        let live = serve(|s| async move {
            let _ = s.recv(rt::buf_pool().get()).await;
        });
        let pool = Pool::new(vec![(live, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        rt::sleep(Duration::from_millis(50)).await;
        let srv = &pool.servers()[0];
        srv.passive().report_response(Some(500));
        srv.passive().report_response(Some(503));
        let s = pool.clone();
        wait_for(Duration::from_millis(500), move || !s.servers()[0].is_up()).await.expect("mark-down not applied");
    });
}

#[test]
fn on_error_fail_check_counts_as_one_failed_check() {
    rt::block_on(async {
        let mut p = base(2000, Probe::Connect);
        p.observe = Some(ObserveMode::Layer4);
        p.error_limit = 1;
        p.on_error = OnError::FailCheck;
        let live = serve(|s| async move {
            let _ = s.recv(rt::buf_pool().get()).await;
        });
        let pool = Pool::new(vec![(live, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        rt::sleep(Duration::from_millis(50)).await;
        let srv = &pool.servers()[0];
        srv.passive().report_connect(false);
        rt::sleep(Duration::from_millis(100)).await;
        assert!(srv.is_up(), "one fail-check out of fall=3 must not take it down");
        for _ in 0..2 {
            srv.passive().report_connect(false);
            rt::sleep(Duration::from_millis(100)).await;
        }
        assert!(!srv.is_up(), "three fail-checks take it down (fall = 3)");
    });
}

/// A server for the check `p`, its state after `errors` failed connections of clients, 60 ms
/// apart, and how many checks it has had by then.
fn watched(on_error: OnError, fastinter: Option<u64>, fail_after: usize, errors: usize) -> (bool, usize) {
    let mut end = None;
    rt::block_on(async {
        let mut p = base(10_000, http_with(Vec::new(), false));
        (p.observe, p.error_limit, p.on_error) = (Some(ObserveMode::Layer4), 1, on_error);
        p.fastinter = fastinter.map(Duration::from_millis);
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = asked.clone();
        let live = serve(move |s| {
            let nth = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async move {
                let _ = s.recv(rt::buf_pool().get()).await;
                let status = if nth < fail_after { "200 OK" } else { "500 Oops" };
                let _ = s.send_all(Buf::from_vec(format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n").into_bytes())).await;
            }
        });
        let pool = Pool::new(vec![(live, 1, false)], Algo::RoundRobin);
        rt::spawn(check_all(&pool, p));
        rt::sleep(Duration::from_millis(100)).await;
        for _ in 0..errors {
            pool.servers()[0].passive().report_connect(false);
            rt::sleep(Duration::from_millis(60)).await;
        }
        rt::sleep(Duration::from_millis(100)).await;
        end = Some((pool.servers()[0].is_up(), asked.load(std::sync::atomic::Ordering::Relaxed)));
    });
    end.unwrap()
}

/// The next check comes sooner, and errors that go on do not put it off.
#[test]
fn on_error_fastinter_brings_the_next_check_nearer() {
    assert_eq!(watched(OnError::FastInter, None, usize::MAX, 1), (true, 1), "there is no fastinter to use");
    assert_eq!(watched(OnError::FastInter, Some(80), usize::MAX, 1), (true, 2));
    let (up, checks) = watched(OnError::FastInter, Some(150), usize::MAX, 8);
    assert!(up && checks >= 3, "{checks} checks in 580 ms");
}

#[test]
fn on_error_sudden_death_makes_the_next_failed_check_the_last() {
    assert_eq!(watched(OnError::SuddenDeath, Some(80), 1, 1), (false, 2));
    assert_eq!(watched(OnError::SuddenDeath, Some(80), usize::MAX, 1), (true, 2), "a check that passes saves it");
}

// ---------------------------------------------------------------- properties

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// No status, header or body makes the HTTP matchers panic, with any rule set.
    #[test]
    fn http_matchers_never_panic(
        status in any::<u16>(),
        body in proptest::collection::vec(any::<u8>(), 0..512),
        hname in "[ -~]{0,8}",
        hval in "[ -~]{0,8}",
        pat in "[ -~]{0,8}",
    ) {
        let rules = vec![
            rule(false, HttpTest::RString(pat.clone())),
            rule(true, HttpTest::RStatus(pat.clone())),
            rule(false, HttpTest::String(pat.as_bytes().to_vec())),
            rule(false, HttpTest::Header { name: Pattern::is(hname.clone()), value: Some(Pattern::is(hval.clone())), whole: true }),
            rule(false, HttpTest::Status(vec![(100, 999)])),
        ];
        let p = HttpProbe::new("/", &rules, true);
        let headers = vec![(hname.to_ascii_lowercase(), hval)];
        let _ = http_expect_ok(&p, status, &headers, &body);
    }

    /// Arbitrary expect windows never panic the tcp-check matchers.
    #[test]
    fn tcp_matchers_never_panic(window in proptest::collection::vec(any::<u8>(), 0..512), pat in "[ -~]{0,8}") {
        let _ = Want::Bytes(pat.as_bytes().to_vec()).matches(&window);
        let _ = Want::Regex(regex::bytes::Regex::new(&pat).ok()).matches(&window);
    }
}
