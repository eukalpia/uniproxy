//! Per-site HTTP options over real sockets: connection modes, `originalto`,
//! `http-send-name-header`, `http-restrict-req-hdr-names`, `unique-id`, captures in the access
//! log, `dontlog-normal`, and the configurable `timeout tarpit`.

use crate::support;

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use support::*;
use uniproxy_http::HttpOptions;
use uniproxy_http::site_opts::restricted_name_ok;
use uniproxy_rt as rt;

/// Runs a proxy with an access log and a backend that answers with `respond`. `yaml_of` gets
/// the backend's address and returns the configuration; `drive` runs the requests on a client
/// thread. Returns the access log text and the backend (for what it saw).
///
/// Lines are waited for, not slept for: the file is polled until `expect_lines` lines are there
/// (or 5 s pass), then a short quiet window checks that no extra line arrives. The writer
/// flushes within 50 ms of an idle line, so the poll is bounded by the log's own cadence.
fn with_access_log(
    respond: impl Fn(&Seen) -> Vec<u8> + 'static,
    yaml_of: impl FnOnce(SocketAddr) -> String,
    drive: impl FnOnce(SocketAddr) + Send + 'static,
    expect_lines: usize,
) -> (String, support::Backend) {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("http-options-{}-{}.log", std::process::id(), rand_tag()));
    let _ = std::fs::remove_file(&path);
    let logger = uniproxy_log::Logger::try_start(uniproxy_log::Sink::File(path.clone()), uniproxy_log::LogOptions::default()).unwrap();
    let handle = logger.handle();
    let (b, text) = rt::block_on(async {
        let b = backend(respond);
        let p = front(&service(&yaml_of(b.addr), HttpOptions::default()), Some(handle));
        client(move || drive(p)).await;
        // Wait for the expected lines, with a deadline.
        let started = Instant::now();
        let mut text = read_lines(&path);
        while text.len() < expect_lines && started.elapsed() < Duration::from_secs(5) {
            rt::sleep(Duration::from_millis(10)).await;
            text = read_lines(&path);
        }
        // Quiet window: an extra line, if the code wrongly logs one, shows up here.
        rt::sleep(Duration::from_millis(150)).await;
        (b, read_lines(&path))
    });
    drop(logger);
    let _ = std::fs::remove_file(&path);
    (text.join("\n"), b)
}

fn read_lines(path: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(path).unwrap_or_default().lines().map(str::to_string).collect()
}

fn rand_tag() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
}

#[test]
fn unique_id_is_sent_to_the_backend_and_logged() {
    let (text, b) = with_access_log(
        |_| ok("x"),
        |be| {
            format!(
                "log:\n  format: \"%ID %ST\"\nsites:\n  a.test:\n    to: [\"{be}\"]\n    unique_id:\n      format: \"id-%[src]\"\n      header: x-unique-id\n"
            )
        },
        |p| {
            let r = one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            assert_eq!(r.status, 200);
        },
        1,
    );
    let seen = b.seen.borrow();
    assert_eq!(seen[0].header("x-unique-id").as_deref(), Some("id-127.0.0.1"));
    assert_eq!(text.trim_end(), "id-127.0.0.1 200", "{text}");
}

/// `%U`, and what the rules left for the log.
#[test]
fn the_log_has_the_bytes_received_the_variables_and_the_stick_counters() {
    let head = "POST / HTTP/1.1\r\nHost: a.test\r\ncontent-length: 5\r\n\r\n";
    let (text, _b) = with_access_log(
        |_| ok("x"),
        |be| {
            format!(
                "log:\n  format: \"%U %[var(txn.id)] %[sc0_http_req_cnt]\"\nstick_tables:\n  t: {{ type: ip, size: 1k, expire: 1m, store: [\"http_req_cnt\"] }}\nsites:\n  a.test:\n    to: [\"{be}\"]\n    http_request:\n      - \"track-sc0 src\"\n      - \"set-var(txn.id) str(abc)\"\n"
            )
        },
        move |p| {
            let r = one(p, format!("{head}hello").as_bytes()).unwrap();
            assert_eq!(r.status, 200);
        },
        1,
    );
    assert_eq!(text.trim_end(), format!("{} abc 1", head.len() + 5));
}

#[test]
fn request_and_response_header_captures_are_cut_to_their_length() {
    let (text, _b) = with_access_log(
        |_| b"HTTP/1.1 200 OK\r\nX-Res: abcdefghij\r\ncontent-length: 2\r\n\r\nok".to_vec(),
        |be| {
            format!(
                "log:\n  format: \"%hr %hs\"\nsites:\n  a.test:\n    to: [\"{be}\"]\n    captures:\n      request:\n        - header: x-req\n          len: 4\n      response:\n        - header: x-res\n          len: 8\n"
            )
        },
        |p| {
            let r = one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Req: 123456\r\n\r\n").unwrap();
            assert_eq!(r.status, 200);
        },
        1,
    );
    assert!(text.contains("{1234} {abcdefgh}"), "{text}");
}

#[test]
fn httpclose_closes_both_sides_after_one_answer() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      connection: close\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let (r, closed) = client(move || {
            let mut s = connect(p);
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let mut pending = Vec::new();
            let r = read_resp(&mut s, &mut pending, false).unwrap();
            (r, closed(&mut s))
        })
        .await;
        assert_eq!(r.header("connection").as_deref(), Some("close"));
        assert!(closed, "the client connection stayed open");
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("connection").as_deref(), Some("close"));
    });
}

#[test]
fn server_close_keeps_the_client_connection_and_closes_the_server_side() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      connection: server-close\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        let (r1, r2) = client(move || {
            let mut s = connect(p);
            let mut pending = Vec::new();
            s.write_all(b"GET /1 HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let r1 = read_resp(&mut s, &mut pending, false).unwrap();
            s.write_all(b"GET /2 HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let r2 = read_resp(&mut s, &mut pending, false).unwrap();
            (r1, r2)
        })
        .await;
        assert_eq!(r1.status, 200);
        assert_eq!(r2.status, 200);
        assert_eq!(r1.header("connection"), None);
        let seen = b.seen.borrow();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].header("connection").as_deref(), Some("close"));
    });
}

#[test]
fn originalto_names_the_address_the_client_connected_to() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      originalto: true\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-original-to").as_deref(), Some(p.to_string().as_str()));
    });
}

#[test]
fn send_name_header_carries_the_chosen_server_address() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!("sites:\n  a.test:\n    to: [\"{}\"]\n    options:\n      send_name_header: X-Server\n", b.addr);
        let p = proxy(&yaml, HttpOptions::default());
        client(move || one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap()).await;
        let seen = b.seen.borrow();
        assert_eq!(seen[0].header("x-server").as_deref(), Some(b.addr.to_string().as_str()));
    });
}

#[test]
fn restrict_req_hdr_names_reject_delete_and_preserve() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!(
            "sites:\n  reject.test:\n    to: [\"{be}\"]\n    options:\n      restrict_req_hdr_names: reject\n  delete.test:\n    to: [\"{be}\"]\n    options:\n      restrict_req_hdr_names: delete\n  keep.test:\n    to: [\"{be}\"]\n",
            be = b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let (rej, del, keep) = client(move || {
            (
                one(p, b"GET / HTTP/1.1\r\nHost: reject.test\r\nX_Bad: 1\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: delete.test\r\nX_Bad: 1\r\nX-Good: 2\r\n\r\n").unwrap(),
                one(p, b"GET / HTTP/1.1\r\nHost: keep.test\r\nX_Bad: 1\r\n\r\n").unwrap(),
            )
        })
        .await;
        assert_eq!(rej.status, 403);
        assert_eq!(del.status, 200);
        assert_eq!(keep.status, 200);
        let seen = b.seen.borrow();
        assert_eq!(seen.len(), 2, "the rejected request must not reach the backend");
        assert_eq!(seen[0].header("x_bad"), None);
        assert_eq!(seen[0].header("x-good").as_deref(), Some("2"));
        assert_eq!(seen[1].header("x_bad").as_deref(), Some("1"));
    });
}

#[test]
fn httpslog_format_is_selected_by_name() {
    let (text, _b) = with_access_log(
        |_| ok("x"),
        |be| format!("log:\n  format: httpslog\nsites:\n  a.test:\n    to: [\"{be}\"]\n"),
        |p| {
            one(p, b"GET /slog HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
        },
        1,
    );
    assert!(text.contains(" 200 "), "{text}");
    // Without TLS its errors are unknown and nothing is resumed; the connection had no error.
    assert!(text.ends_with("\"GET /slog HTTP/1.1\" 0/-/-/-/0 -/-/-"), "{text}");
}

/// `option httpslog` of one site: its lines have that layout, those of the others do not.
#[test]
fn httpslog_is_the_format_of_the_site_that_asks_for_it() {
    let (text, _b) = with_access_log(
        |_| ok("x"),
        |be| format!("log:\n  format: \"plain %HU\"\nsites:\n  a.test:\n    to: [\"{be}\"]\n    log: {{ format: httpslog }}\n  b.test:\n    to: [\"{be}\"]\n"),
        |p| {
            one(p, b"GET /a HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            one(p, b"GET /b HTTP/1.1\r\nHost: b.test\r\n\r\n").unwrap();
        },
        2,
    );
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].ends_with("\"GET /a HTTP/1.1\" 0/-/-/-/0 -/-/-"), "{text}");
    assert_eq!(lines[1], "plain /b");
}

/// The lines about `GET /<path>` for each of `paths`, by a site with these rules and options.
fn told(options: &str, rules: &str, paths: &'static [&'static str], lines: usize) -> Vec<String> {
    let (text, _b) = with_access_log(
        |s| match s.head.split(' ').nth(1) {
            Some("/missing") => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
            Some("/broken") => b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\n\r\n".to_vec(),
            _ => ok("x"),
        },
        |be| format!("log:\n  format: \"%HP %ST %ts\"\nsites:\n  a.test:\n    to: [\"{be}\"]\n    options: {{ {options} }}\n{rules}"),
        move |p| {
            for path in paths {
                one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap();
            }
        },
        lines,
    );
    text.lines().map(str::to_owned).collect()
}

/// As HAProxy has it: an answer below 500 is normal, whoever is to blame for a 404; a request
/// that a rule has refused is not.
#[test]
fn dontlog_normal_leaves_only_what_went_wrong() {
    let rules = "    http_request:\n      - \"deny status 403 if { path /denied }\"\n      - \"redirect location /x if { path /moved }\"\n";
    let seen = told("dontlog_normal: true", rules, &["/yes", "/missing", "/moved", "/broken", "/denied"], 2);
    assert_eq!(seen, ["/broken 500 --", "/denied 403 PR"]);
}

#[test]
fn set_log_level_silent_leaves_out_the_line() {
    let on_request = "    http_request:\n      - \"set-log-level silent if { path /ping }\"\n";
    assert_eq!(told("", on_request, &["/ping", "/a"], 1), ["/a 200 --"]);
    // What is said last counts, also when the answer is there.
    let on_both = "    http_request:\n      - \"set-log-level silent\"\n    http_response:\n      - \"set-log-level info if { status 404 }\"\n";
    assert_eq!(told("", on_both, &["/a", "/missing"], 1), ["/missing 404 --"]);
}

#[test]
fn timeout_tarpit_sets_how_long_a_tarpit_holds_the_client() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        let yaml = format!(
            "sites:\n  a.test:\n    to: [\"{}\"]\n    timeouts:\n      tarpit: 300ms\n    http_request:\n      - \"tarpit if {{ path /slow }}\"\n",
            b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let (elapsed, status) = client(move || {
            let t = Instant::now();
            let r = one(p, b"GET /slow HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            (t.elapsed(), r.status)
        })
        .await;
        assert_eq!(status, 500);
        // The tarpit must hold for at least its delay; no upper bound, which would be timing luck.
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
    });
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// `http-restrict-req-hdr-names` accepts exactly the names made of `[A-Za-z0-9-]`.
    #[test]
    fn restricted_names_are_exactly_the_alnum_hyphen_set(name in proptest::collection::vec(any::<u8>(), 0..80)) {
        let want = !name.is_empty() && name.iter().all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-'));
        prop_assert_eq!(restricted_name_ok(&name), want);
    }
}

#[test]
fn site_timeouts_tarpit_holds_site_rules_and_route_tarpit_holds_route_rules() {
    rt::block_on(async {
        let b = backend(|_| ok("x"));
        // Site rules use the site's tarpit (300 ms); the route's own tarpit (900 ms) is for its rules.
        let yaml = format!(
            "sites:\n  a.test:\n    timeouts:\n      tarpit: 300ms\n    http_request:\n      - \"tarpit if {{ path /site }}\"\n    routes:\n      - path: /route/*\n        to: [\"{be}\"]\n        timeouts:\n          tarpit: 900ms\n        http_request:\n          - \"tarpit if {{ path /route/x }}\"\n      - to: [\"{be}\"]\n",
            be = b.addr
        );
        let p = proxy(&yaml, HttpOptions::default());
        let (site_time, route_time) = client(move || {
            let t = Instant::now();
            one(p, b"GET /site HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            let site_time = t.elapsed();
            let t = Instant::now();
            one(p, b"GET /route/x HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            (site_time, t.elapsed())
        })
        .await;
        // Lower bounds only: a tarpit must hold at least its delay.
        assert!(site_time >= Duration::from_millis(300), "site rules: {site_time:?}");
        assert!(route_time >= Duration::from_millis(900), "route rules: {route_time:?}");
    });
}

#[test]
fn site_timeouts_accept_only_tarpit() {
    let src = "sites:\n  a.test:\n    timeouts:\n      connect: 1s\n    routes:\n      - to: [\"10.0.0.1:80\"]\n";
    assert!(uniproxy_config::from_yaml(src, "t.yaml").is_err());
}

/// The log line names the server that could not be reached; `-` would hide where to look.
#[test]
fn a_server_that_cannot_be_reached_is_named_in_the_log() {
    let (text, _b) = with_access_log(
        |_| ok("x"),
        |_| "sites:\n  a.test:\n    to: [\"127.0.0.1:1\"]\n    health: off\n".into(),
        |p| assert_eq!(one(p, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status, 503),
        1,
    );
    assert!(text.contains("a.test/127.0.0.1:1 503"), "{text}");
}

/// A client that was held is told apart in the log from one that was refused at once.
#[test]
fn a_tarpit_has_its_own_termination_state() {
    let rest = "    to: [\"127.0.0.1:1\"]\n    timeouts: { tarpit: 20ms }\n    http_request:\n      - tarpit if { path /t }\n      - deny\n";
    let lines = log_lines("%ts %ST", rest, 2, |p| {
        for path in ["/t", "/d"] {
            one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        }
    });
    assert_eq!(lines, ["PT 500", "PR 403"]);
}
