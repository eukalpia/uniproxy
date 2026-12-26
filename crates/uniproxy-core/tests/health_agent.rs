//! Agent-check reply grammar and its effect on a server.

use proptest::prelude::*;
use uniproxy_core::agent::{AgentError, AgentReply, AgentState, apply, parse_reply};
use uniproxy_core::lb::{AdminState, Algo, Pool};

#[test]
fn words_are_separated_by_spaces_or_commas() {
    let r = parse_reply(b"up,50%  maxconn:10\n").unwrap();
    assert_eq!(
        r,
        AgentReply { state: Some(AgentState::Up), admin: None, weight_percent: Some(50), maxconn: Some(10), problem: None }
    );
    let r = parse_reply(b"drain 20%,ready").unwrap();
    assert_eq!(r.admin, Some(AdminState::Ready), "later words override earlier ones");
    assert_eq!(r.weight_percent, Some(20));
}

#[test]
fn down_fail_and_stopped_all_mean_down() {
    for w in ["down", "fail", "stopped", "DOWN", "Fail"] {
        assert_eq!(parse_reply(w.as_bytes()).unwrap().state, Some(AgentState::Down), "{w}");
    }
}

#[test]
fn comments_run_to_the_end_of_the_line() {
    let r = parse_reply(b"maint # going away, really\n").unwrap();
    assert_eq!(r.admin, Some(AdminState::Maint));
    let r = parse_reply(b"# only a comment").unwrap();
    assert_eq!(r, AgentReply::default());
}

#[test]
fn unknown_words_are_ignored() {
    let r = parse_reply(b"sparkle up").unwrap();
    assert_eq!(r.state, Some(AgentState::Up));
}

/// One word that is wrong does not undo the others: `down` counts, whatever stands beside it.
#[test]
fn a_bad_number_leaves_the_other_words_as_they_are() {
    let of = |line: &[u8]| parse_reply(line).unwrap();
    for (bad, problem) in [
        ("x%", AgentError::BadPercent("x%".into())),
        ("-5%", AgentError::BadPercent("-5%".into())),
        ("5x%", AgentError::BadPercent("5x%".into())),
        ("maxconn:-1", AgentError::BadMaxconn("maxconn:-1".into())),
        ("maxconn:", AgentError::BadMaxconn("maxconn:".into())),
    ] {
        let expected = AgentReply { state: Some(AgentState::Down), admin: Some(AdminState::Drain), problem: Some(problem), ..AgentReply::default() };
        assert_eq!(of(format!("{bad} down drain").as_bytes()), expected);
        assert_eq!(of(format!("down, drain, {bad}").as_bytes()), expected);
    }
    assert_eq!(of(b"x% 40% y%").weight_percent, Some(40));
    assert_eq!(parse_reply(&[0xff, 0xfe]), Err(AgentError::NotText));
}

/// As HAProxy: up to a weight of 256.
#[test]
fn more_than_all_of_the_weight_is_a_percentage_too() {
    let pool = Pool::new(vec![(([127, 0, 0, 1], 9).into(), 10, false)], Algo::RoundRobin);
    let s = &pool.servers()[0];
    for (word, weight) in [("150%", 15), ("99999999999999999999%", 256), ("2560%", 256), ("0%", 0), ("1%", 1)] {
        apply(s, &parse_reply(word.as_bytes()).unwrap());
        assert_eq!(s.weight(), weight, "{word}");
    }
}

#[test]
fn percent_scales_the_configured_weight_and_maxconn_and_state_apply() {
    let pool = Pool::new(vec![(([127, 0, 0, 1], 9).into(), 200, false)], Algo::RoundRobin);
    let s = &pool.servers()[0];
    apply(s, &parse_reply(b"50% maxconn:7 drain").unwrap());
    assert_eq!(s.weight(), 100, "50% of the configured 200");
    assert_eq!(s.max_connections(), 7);
    assert_eq!(s.admin_state(), AdminState::Drain);
    apply(s, &parse_reply(b"ready").unwrap());
    assert_eq!(s.weight(), 100, "no percent word: weight unchanged");
    assert_eq!(s.admin_state(), AdminState::Ready);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Arbitrary bytes never panic the agent-reply parser.
    #[test]
    fn parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = parse_reply(&bytes);
    }

    /// Arbitrary text of percent and maxconn-like words never panics either.
    #[test]
    fn parser_never_panics_on_word_soup(words in proptest::collection::vec("[ -~]{0,12}", 0..20)) {
        let _ = parse_reply(words.join(" ").as_bytes());
    }
}

#[test]
fn a_server_gets_traffic_only_when_checks_and_agent_both_allow_it() {
    let pool = Pool::new(vec![(([127, 0, 0, 1], 9).into(), 1, false)], Algo::RoundRobin);
    let s = &pool.servers()[0];
    let say = |w: &str| apply(s, &parse_reply(w.as_bytes()).unwrap());
    assert!(s.usable());
    say("down");
    assert!(!s.is_up() && !s.usable());
    s.set_up(true);
    assert!(!s.is_up(), "a passing check does not overrule the agent");
    say("50%");
    assert!(!s.is_up(), "a reply without a state changes no state");
    say("up");
    assert!(s.usable());
    s.set_up(false);
    say("up");
    assert!(!s.is_up(), "the agent does not overrule a failing check");
}

/// `disable agent`: a reply that is on its way then changes nothing, and what the agent has said of the
/// server's health holds no longer: nobody else could take it back.
#[test]
fn a_disabled_agent_has_no_say() {
    let pool = Pool::new(vec![(([127, 0, 0, 1], 9).into(), 200, false)], Algo::RoundRobin);
    let s = &pool.servers()[0];
    s.set_agent_configured();
    let say = |w: &str| apply(s, &parse_reply(w.as_bytes()).unwrap());
    say("down 50%");
    assert!(!s.is_up());
    s.set_agent_enabled(false);
    assert!(s.is_up(), "its checks pass, and the agent is not asked");
    assert_eq!(s.weight(), 100, "what it has set stays, as in HAProxy");
    say("down 10% maxconn:7 drain");
    assert_eq!((s.is_up(), s.weight(), s.max_connections(), s.admin_state()), (true, 100, 0, AdminState::Ready));
    s.set_up(false);
    s.set_agent_enabled(true);
    say("up");
    assert!(!s.is_up(), "a check has failed meanwhile");
    s.set_up(true);
    say("50% drain maxconn:7");
    assert_eq!((s.is_up(), s.weight(), s.max_connections(), s.admin_state()), (true, 100, 7, AdminState::Drain));
}

/// An agent that cannot be reached is one line in the log, not one for each time that it is asked.
#[test]
fn an_agent_that_is_gone_is_told_once_and_again_when_it_is_back() {
    use std::io::Write;
    use std::time::{Duration, Instant};
    use uniproxy_config::model::{AgentCheck, HealthCheck};
    use uniproxy_core::health::CheckParams;
    use uniproxy_rt as rt;

    let ((), lines) = rt::note::capture(|| {
        rt::block_on(async {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let at = listener.local_addr().unwrap();
            // Nobody has another address of this machine at that port.
            let agent = AgentCheck { addr: Some("127.0.0.1".parse().unwrap()), port: 1, inter: Duration::from_millis(5), send: None };
            let every = HealthCheck { every: Duration::from_secs(3600), agent: Some(agent.clone()), ..HealthCheck::default() };
            let check = |port| {
                let mut check = CheckParams::compile(&every, &uniproxy_acl::cond::AclSet::new()).unwrap();
                check.agent = Some(AgentCheck { port, ..agent.clone() });
                check
            };
            let of = |name: &str| {
                let spec = uniproxy_core::lb::ServerSpec { name: Some(name.into()), ..uniproxy_core::lb::ServerSpec::new(at) };
                Pool::with_limits(vec![spec], Algo::RoundRobin)
            };
            let (gone, odd) = (of("gone"), of("odd"));
            rt::spawn(crate::support::check_all(&gone, check(1)));
            rt::spawn(crate::support::check_all(&odd, check(at.port())));
            // The other one says something that is not understood, five times, and then what it should.
            let answered = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = answered.clone();
            std::thread::spawn(move || {
                for (i, stream) in listener.incoming().flatten().enumerate() {
                    let _ = (&stream).write_all(if i < 5 { b"up x%\n" } else { b"up 50%\n" });
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
            let started = Instant::now();
            while answered.load(std::sync::atomic::Ordering::SeqCst) < 10 {
                assert!(started.elapsed() < Duration::from_secs(10));
                rt::sleep(Duration::from_millis(5)).await;
            }
        });
    });
    let of = |name: &str| lines.iter().filter(|l| l.contains(name)).cloned().collect::<Vec<_>>();
    assert_eq!(of("server gone").len(), 1, "{lines:?}");
    let odd = of("server odd");
    assert!(matches!(&odd[..], [first, second] if first.contains("x%") && second.contains("well again")), "{odd:?}");
}
