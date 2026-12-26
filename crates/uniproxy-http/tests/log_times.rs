//! The timers of configuration.txt 8.4 in the access log, and what else a line says of the
//! stages of a request: the queues, the server, the connection to it.

use std::io::Write;
use std::thread::sleep;
use std::time::Duration;

use crate::support;

use support::*;

const TIMES: &str = "%Th %Ti %TR %Tw %Tc %Tr %Td %Tq %Ta %Tt %Tu";
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The numbers of a line of [`TIMES`], after checking that the parts make up the sums.
fn times(line: &str) -> [i64; 7] {
    let t: Vec<i64> = line.split(' ').map(|w| w.parse().unwrap_or_else(|_| panic!("{line}"))).collect();
    let [th, ti, tr, tw, tc, tresp, td, tq, ta, tt, tu] = t[..] else { panic!("{line}") };
    assert_eq!(tq, th + ti + tr, "{line}");
    assert_eq!(ta, tr + tw + tc + tresp + td, "{line}");
    assert_eq!(tt, th + ti + ta, "{line}");
    assert_eq!(tu, tt - ti, "{line}");
    [th, ti, tr, tw, tc, tresp, td]
}

#[test]
fn every_stage_of_a_request_has_its_time() {
    let (server, _) = counting_backend(ms(90));
    let seen = log_lines(TIMES, &format!("    to: [\"{server}\"]\n"), 2, |p| {
        let (mut c, mut rest) = (connect(p), Vec::new());
        sleep(ms(60));
        c.write_all(GET).unwrap();
        assert_eq!(read_resp(&mut c, &mut rest, false).unwrap().status, 200);
        sleep(ms(70));
        c.write_all(&GET[..20]).unwrap();
        sleep(ms(80));
        c.write_all(&GET[20..]).unwrap();
        assert_eq!(read_resp(&mut c, &mut rest, false).unwrap().status, 200);
    });
    // Whatever a stage did not get would be missing here, as the parts make up the total.
    let [th, ti, _, _, _, response, _] = times(&seen[0]);
    assert!(th == 0 && ti >= 55 && response >= 85, "{seen:?}");
    let [th, ti, head, _, _, response, _] = times(&seen[1]);
    assert!(th == 0 && ti >= 65 && head >= 75 && response >= 85, "{seen:?}");
}

#[test]
fn the_idle_time_of_an_http2_request_is_that_since_the_last_one() {
    let (server, _) = counting_backend(ms(1));
    let seen = log_lines(TIMES, &format!("    to: [\"{server}\"]\n"), 2, |p| {
        let mut c = h2c::Client::connect(p);
        for _ in 0..2 {
            let id = c.send("GET", "a.test", "/", &[], None);
            assert_eq!(c.read(id).status, 200);
            sleep(ms(80));
        }
    });
    assert!(times(&seen[1])[1] >= 75, "{seen:?}");
}

#[test]
fn a_request_that_waits_in_the_queue_says_how_long_and_behind_how_many() {
    // Far longer than the clients are apart: a busy machine may start one of them late.
    let (server, _) = counting_backend(ms(300));
    let site = format!("    to: {{ addr: \"{server}\", max_connections: 1 }}\n    timeouts: {{ queue: 5s }}\n    health: off\n");
    let seen = log_lines("%HP %Tw %bq %sc %bc", &site, 3, |p| {
        let clients: Vec<_> = ["/a", "/b", "/c"]
            .map(|path| {
                let one = std::thread::spawn(move || one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap().status);
                sleep(ms(30));
                one
            })
            .into();
        assert!(clients.into_iter().all(|c| c.join().unwrap() == 200));
    });
    let words: Vec<Vec<&str>> = seen.iter().map(|l| l.split(' ').collect()).collect();
    let waited: Vec<i64> = words.iter().map(|w| w[1].parse().unwrap()).collect();
    assert!(waited[1] >= 80 && waited[2] >= waited[1] + 80, "{seen:?}");
    assert_eq!([words[0][2], words[1][2], words[2][2]], ["0", "0", "1"], "{seen:?}");
    // The one that has just left is counted; the next may be there already.
    assert!(words.iter().all(|w| ["1", "2"].contains(&w[3]) && w[3] == w[4]), "{seen:?}");
}

#[test]
fn a_stage_that_was_not_reached_prints_minus_one() {
    // Nobody listens there: the server is named, and there was no connection.
    let nobody = "127.0.0.1:1";
    let site = format!("    to: {{ addr: \"{nobody}\" }}\n    health: off\n    http_request:\n      - \"deny if {{ path /no }}\"\n");
    let seen = log_lines("%ST %ts %s %Tw %Tc %Tr %Td", &site, 2, |p| {
        assert_eq!(one(p, b"GET /no HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status, 403);
        assert_eq!(one(p, GET).unwrap().status, 503);
    });
    assert_eq!(seen[0], "403 PR - -1 -1 -1 -1");
    let rest = seen[1].strip_prefix(&format!("503 SC {nobody} ")).unwrap_or_else(|| panic!("{seen:?}"));
    assert!(rest.ends_with(" -1 -1 -1") && !rest.starts_with('-'), "{seen:?}");
}

#[test]
fn a_head_that_never_ends_is_a_bad_request() {
    let site = "    to: [\"127.0.0.1:9\"]\n    health: off\n";
    let seen = log_lines("%ST %ts %U %TR %{+Q}r", site, 2, |p| {
        connect(p).write_all(&GET[..20]).unwrap();
        sleep(ms(50));
        // One that sends nothing leaves no line.
        drop(connect(p));
        let mut c = connect(p);
        c.write_all(&[b"GET / HTTP/1.1\r\nX: ".as_slice(), &vec![b'a'; 70_000]].concat()).unwrap();
        assert_eq!(read_resp(&mut c, &mut Vec::new(), false).unwrap().status, 431);
    });
    assert_eq!(seen[0], "400 CR 20 -1 \"<BADREQ>\"");
    assert!(seen[1].starts_with("431 PR ") && seen[1].ends_with(" -1 \"<BADREQ>\""), "{seen:?}");
}

#[test]
fn every_request_has_a_number_of_its_own() {
    let (server, _) = counting_backend(ms(1));
    let site = format!("    to: [\"{server}\"]\n    unique_id: {{ format: \"%rt:%pid\", header: x-id }}\n");
    let seen = log_lines("%rt %pid %ID %[txn.id32]", &site, 2, |p| {
        let (mut c, mut rest) = (connect(p), Vec::new());
        for _ in 0..2 {
            c.write_all(GET).unwrap();
            assert_eq!(read_resp(&mut c, &mut rest, false).unwrap().status, 200);
        }
    });
    let pid = std::process::id();
    for l in &seen {
        let n = l.split(' ').next().unwrap();
        assert_eq!(*l, format!("{n} {pid} {n}:{pid} {n}"));
    }
    assert_ne!(seen[0], seen[1]);
}

/// The slots are numbered as in the configuration, those of the rules after the declared ones,
/// and all of them are seen by every rule, the answer and the log.
#[test]
fn what_the_rules_capture_is_there_until_the_log_line() {
    let (server, _) = counting_backend(ms(1));
    let site = format!(
        concat!(
            "    to: [\"{}\"]\n    unique_id: {{ format: \"id%rt\" }}\n",
            "    captures:\n      request: [{{ len: 3 }}, {{ header: host, len: 9 }}]\n      response: [{{ header: content-length, len: 9 }}]\n",
            "    http_request:\n",
            "      - \"capture path len 5\"\n      - \"capture method id 0\"\n      - \"set-var(txn.seen) capture.req.hdr(2)\"\n",
            "      - \"deny if {{ path /denied }}\"\n",
            "    http_response:\n",
            "      - \"set-header X-Seen %[capture.req.hdr(0)],%[capture.req.hdr(2)],%[var(txn.seen)]\"\n",
        ),
        server
    );
    let seen = log_lines("%HU %ST %hr %hs %[capture.req.hdr(2)] %ID", &site, 2, |p| {
        let answer = one(p, b"PUT /longer HTTP/1.1\r\nHost: a.test\r\ncontent-length: 0\r\n\r\n").unwrap();
        assert_eq!(answer.header("x-seen").as_deref(), Some("PUT,/long,/long"));
        assert_eq!(one(p, b"GET /denied HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap().status, 403);
    });
    assert!(seen[0].starts_with("/longer 200 {PUT|a.test|/long} {2} /long id"), "{seen:?}");
    // A refused request is the one that somebody will look for.
    assert!(seen[1].starts_with("/denied 403 {GET|a.test|/deni} "), "{seen:?}");
    assert!(seen[1].contains(" /deni id"), "{seen:?}");
}

#[test]
fn a_line_knows_the_connection_to_the_server() {
    let (server, _) = counting_backend(ms(1));
    let seen = log_lines("%s %bi %bp %[bc_src]:%[bc_src_port] %[bc_reused] %[srv_id] %[be_conn]", &format!("    to: [\"{server}\"]\n"), 2, |p| {
        let (mut c, mut rest) = (connect(p), Vec::new());
        for _ in 0..2 {
            c.write_all(GET).unwrap();
            read_resp(&mut c, &mut rest, false).unwrap();
        }
    });
    let port = seen[0].split(' ').nth(2).unwrap();
    assert_ne!(port, "0");
    assert_eq!(seen[0], format!("{server} 127.0.0.1 {port} 127.0.0.1:{port} 0 1 0"));
    assert_eq!(seen[1], format!("{server} 127.0.0.1 {port} 127.0.0.1:{port} 1 1 0"));
}

#[test]
fn the_rules_see_the_times_so_far() {
    let (server, _) = counting_backend(ms(60));
    let site = format!(
        "    to: [\"{server}\"]\n    http_request:\n      - \"set-var(txn.idle) req.timer.idle\"\n    http_response:\n      - \"set-header X-Times '%[var(txn.idle)] %[req.timer.queue] %[res.timer.hdr] %[txn.timer.total]'\"\n"
    );
    log_lines("%ST", &site, 1, |p| {
        let mut c = connect(p);
        sleep(ms(50));
        c.write_all(GET).unwrap();
        let answer = read_resp(&mut c, &mut Vec::new(), false).unwrap();
        let times = answer.header("x-times").unwrap();
        let t: Vec<i64> = times.split(' ').map(|w| w.parse().unwrap()).collect();
        assert!(t[0] >= 45 && t[1] >= 0 && t[2] >= 55 && t[3] >= t[1] + t[2], "{times}");
    });
}

/// `set-priority-class` and `set-priority-offset`: who has come last is served first, and the log says why.
#[test]
fn the_rules_say_who_of_those_in_the_queue_is_served_first() {
    let (server, _) = counting_backend(ms(300));
    let rules = "    http_request:\n      - \"set-priority-class int(-1) if { path /high }\"\n      - \"set-priority-offset int(-5000) if { path /early }\"\n      - \"set-priority-class int(1) if { path /low }\"\n";
    let site = format!("    to: {{ addr: \"{server}\", max_connections: 1 }}\n    timeouts: {{ queue: 30s }}\n    health: off\n{rules}");
    let seen = log_lines("%HP %[prio_class] %[prio_offset]", &site, 5, |p| {
        let clients: Vec<_> = ["/first", "/low", "/plain", "/early", "/high"]
            .map(|path| {
                let one = std::thread::spawn(move || one(p, format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n").as_bytes()).unwrap().status);
                sleep(ms(40));
                one
            })
            .into();
        assert!(clients.into_iter().all(|c| c.join().unwrap() == 200));
    });
    assert_eq!(seen, ["/first 0 0", "/high -1 0", "/early 0 -5000", "/plain 0 0", "/low 1 0"]);
}
