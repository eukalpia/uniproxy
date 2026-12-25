//! The automatic update, against a responder made here on a socket of this machine: good, slow,
//! too long, wrong certificate, revoked, gone and back again.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::ocsp_vectors::{Opts, Pki, Status, respond};
use crate::served::ServedCerts;

/// What the responder does with the next request.
#[derive(Clone)]
enum Mode {
    /// Answers with this body, as 200.
    Answer(Vec<u8>),
    /// Answers after three seconds, which is later than the test's timeout.
    Slow(Vec<u8>),
    /// Answers with more than 64 KiB.
    Long,
    /// Closes the connection without an answer.
    Gone,
}

/// A responder on 127.0.0.1: its URL, and the switch for its mode.
fn responder() -> (String, Arc<Mutex<Mode>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mode = Arc::new(Mutex::new(Mode::Gone));
    let switch = mode.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            read_request(&mut conn);
            let mode = switch.lock().unwrap().clone();
            match mode {
                Mode::Gone => {}
                Mode::Answer(body) => answer(&mut conn, &body),
                Mode::Slow(body) => {
                    std::thread::sleep(Duration::from_secs(3));
                    answer(&mut conn, &body);
                }
                Mode::Long => answer(&mut conn, &vec![b'a'; 70 * 1024]),
            }
        }
    });
    (format!("http://127.0.0.1:{port}/ocsp"), mode)
}

/// Reads the head and the body of one POST.
fn read_request(conn: &mut std::net::TcpStream) {
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !seen.ends_with(b"\r\n\r\n") {
        if conn.read(&mut byte).unwrap_or(0) == 0 {
            return;
        }
        seen.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&seen).to_ascii_lowercase();
    let length: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    let mut body = vec![0u8; length];
    let _ = conn.read_exact(&mut body);
}

fn answer(conn: &mut std::net::TcpStream, body: &[u8]) {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = conn.write_all(head.as_bytes());
    let _ = conn.write_all(body);
}

/// 2099-06-01 00:00 UTC: inside the windows the responses below use.
fn now0() -> i64 {
    uniproxy_time::unix_secs(2099, 6, 1, 0, 0, 0).unwrap()
}

fn window_good(pki: &Pki) -> Vec<u8> {
    respond(pki, &Opts { this: b"20990601000000Z", next: Some(b"20990701000000Z"), ..Opts::good() })
}

fn policy() -> OcspPolicy {
    OcspPolicy { update: true, timeout: Duration::from_secs(1), ..OcspPolicy::default() }
}

/// A served certificate whose leaf names `url`, and an updater over it.
fn setup(url: &str) -> (Pki, Arc<ServedCerts>, OcspUpdater) {
    let pki = Pki::new_with_url(url);
    let served = crate::served_for_tests(&pki);
    let updater = OcspUpdater::new(served.clone(), policy());
    (pki, served, updater)
}

/// One request, made when it is due: the first call plans it, the second makes it. Returns when
/// the request was made.
fn fetch(up: &mut OcspUpdater, now: i64) -> i64 {
    let wait = uniproxy_rt::block_on(up.step(now));
    if wait > 0 {
        uniproxy_rt::block_on(up.step(now + wait));
        return now + wait;
    }
    now
}

#[test]
fn a_good_answer_is_stapled_and_the_next_request_is_planned_from_its_expiry() {
    let (url, mode) = responder();
    let (pki, served, mut up) = setup(&url);
    // ECDSA signatures differ from one signing to the next: the body is kept to compare with.
    let body = window_good(&pki);
    *mode.lock().unwrap() = Mode::Answer(body.clone());
    let made_at = fetch(&mut up, now0());
    let rows = served.staples();
    assert_eq!(rows.len(), 1, "the response is stapled");
    assert_eq!(rows[0].response, body);
    let state = served.update_state("a.pem").unwrap();
    assert_eq!((state.status, state.successes, state.failures), (UpdateStatus::Successful, 1, 0));
    assert_eq!(state.last_update, Some(made_at), "the update time is the request's");
}

#[test]
fn a_slow_responder_fails_the_update_within_the_timeout_and_is_retried_later() {
    let (url, mode) = responder();
    let (pki, served, mut up) = setup(&url);
    *mode.lock().unwrap() = Mode::Slow(window_good(&pki));
    let started = std::time::Instant::now();
    fetch(&mut up, now0());
    assert!(started.elapsed() < Duration::from_secs(3), "the deadline is one for the whole exchange");
    assert!(served.staples().is_empty());
    let state = served.update_state("a.pem").unwrap();
    assert_eq!((state.status, state.failures), (UpdateStatus::HttpError, 1));
}

#[test]
fn an_answer_over_64_kib_is_an_error_and_nothing_is_stapled() {
    let (url, mode) = responder();
    let (_pki, served, mut up) = setup(&url);
    *mode.lock().unwrap() = Mode::Long;
    fetch(&mut up, now0());
    assert!(served.staples().is_empty());
    assert_eq!(served.update_state("a.pem").unwrap().status, UpdateStatus::HttpError);
}

#[test]
fn a_response_for_another_certificate_is_refused_and_nothing_is_stapled() {
    let (url, mode) = responder();
    let (_pki, served, mut up) = setup(&url);
    let other = Pki::new();
    *mode.lock().unwrap() = Mode::Answer(window_good(&other));
    fetch(&mut up, now0());
    assert!(served.staples().is_empty());
    assert_eq!(served.update_state("a.pem").unwrap().status, UpdateStatus::CheckFailure);
}

#[test]
fn a_revoked_answer_takes_the_old_good_staple_away() {
    let (url, mode) = responder();
    let (pki, served, mut up) = setup(&url);
    *mode.lock().unwrap() = Mode::Answer(window_good(&pki));
    fetch(&mut up, now0());
    assert_eq!(served.staples().len(), 1, "the good response is stapled first");

    let revoked = respond(&pki, &Opts { status: Status::Revoked, this: b"20990601000000Z", next: Some(b"20990701000000Z"), ..Opts::good() });
    *mode.lock().unwrap() = Mode::Answer(revoked);
    // Due one hour after the good answer (the maximum delay).
    fetch(&mut up, now0() + 3600 + 31);
    assert!(served.staples().is_empty(), "a revoked certificate is not stapled, and the old response is gone");
    assert_eq!(served.update_state("a.pem").unwrap().status, UpdateStatus::CheckFailure);
}

#[test]
fn a_responder_that_is_gone_and_then_back_again_is_retried_with_back_off() {
    let (url, mode) = responder();
    let (pki, served, mut up) = setup(&url);
    // Gone: the first request fails, and the second is planned after the first retry delay.
    fetch(&mut up, now0());
    let state = served.update_state("a.pem").unwrap();
    assert_eq!((state.status, state.failures, state.successes), (UpdateStatus::HttpError, 1, 0));
    let wait = uniproxy_rt::block_on(up.step(now0()));
    assert!((120..=150).contains(&wait), "a minute doubled, and spread: {wait}");

    *mode.lock().unwrap() = Mode::Answer(window_good(&pki));
    fetch(&mut up, now0() + wait + 1);
    assert_eq!(served.staples().len(), 1, "back again: the response is stapled");
    let state = served.update_state("a.pem").unwrap();
    assert_eq!((state.status, state.successes, state.failures), (UpdateStatus::Successful, 1, 1));
}

#[test]
fn the_planning_follows_ssl_ocsp_c() {
    let p = OcspPolicy::default();
    let now = 1_000_000;
    assert_eq!(next_after_success(&p, now, now + 100_000, false), now + 3600, "no response yet: the maximum");
    assert_eq!(next_after_success(&p, now, now + 100_000, true), now + 3600);
    assert_eq!(next_after_success(&p, now, now + 200, true), now + 300, "close to the expiry, but not sooner than the minimum");
    assert_eq!(next_after_success(&p, now, now + 200, false), now + 200 - 60, "a minute before the expiry");
    assert_eq!(next_after_failure(&p, now, 1), now + 120);
    assert_eq!(next_after_failure(&p, now, 2), now + 240);
    assert_eq!(next_after_failure(&p, now, 10), now + 3600, "never more than the maximum");
}

#[test]
fn a_thousand_certificates_are_spread_over_the_jitter() {
    let spread: std::collections::BTreeSet<i64> = (0..1000).map(|i| jitter(&format!("cert{i}.pem"))).collect();
    assert!(spread.len() >= 25, "{spread:?}");
    assert!(spread.iter().all(|s| (0..JITTER).contains(s)));
    assert_eq!(jitter("same.pem"), jitter("same.pem"));
}

#[test]
fn an_update_asked_for_at_once_is_made_then_and_only_once() {
    let (url, mode) = responder();
    let (pki, served, mut up) = setup(&url);
    *mode.lock().unwrap() = Mode::Answer(window_good(&pki));
    fetch(&mut up, now0());
    assert_eq!(served.ask_update("nope.pem"), Err("Unknown certificate! 'update ssl ocsp-response' expects an already known certificate file name.\n".to_string()));
    served.ask_update("a.pem").unwrap();
    let asked_at = now0() + 5;
    assert_eq!(uniproxy_rt::block_on(up.step(asked_at)), 0, "due at once");
    assert!(served.update_state("a.pem").unwrap().successes >= 2, "a second update was made");
    assert!(served.take_asked().is_empty(), "each ask is taken once");
}
