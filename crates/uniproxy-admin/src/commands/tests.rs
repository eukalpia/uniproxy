use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream as Client};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::*;
use crate::tests::test_admin;
use crate::{Admin, Events, Follower};

const TOKEN: &str = "a-token-of-the-command-socket";
const SILENCE: Duration = Duration::from_secs(5);

/// A command socket on a port of its own.
fn socket(admin: Admin, level: Level, token: Option<&str>, silence: Duration) -> SocketAddr {
    let listener = rt::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    let socket = CommandSocket { accept: listener.into(), rules: SocketRules { level, severity: Severity::None, token: token.map(str::to_owned) } };
    Endpoint::new(admin).take_commands(vec![socket], None, silence);
    addr
}

/// Runs what blocks on a thread of its own while the socket is served.
fn beside<T: Send + 'static>(serve: impl FnOnce() -> SocketAddr, work: impl FnOnce(SocketAddr) -> T + Send + 'static) -> T {
    rt::block_on(async {
        let addr = serve();
        let thread = std::thread::spawn(move || work(addr));
        while !thread.is_finished() {
            rt::sleep(Duration::from_millis(2)).await;
        }
        thread.join().unwrap()
    })
}

fn connect(addr: SocketAddr) -> Client {
    let s = Client::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

/// What `socat` does: sends all it has, ends its side, and reads to the end.
fn socat(addr: SocketAddr, text: &str) -> String {
    let mut s = connect(addr);
    s.write_all(text.as_bytes()).unwrap();
    // (An error: the answer is there already, and the other side has closed.)
    let _ = s.shutdown(Shutdown::Write);
    rest(s)
}

fn rest(mut s: Client) -> String {
    let mut got = String::new();
    s.read_to_string(&mut got).unwrap();
    got
}

fn until(s: &mut Client, end: &str) -> String {
    let mut got = Vec::new();
    while !got.ends_with(end.as_bytes()) {
        let mut b = [0];
        s.read_exact(&mut b).unwrap_or_else(|e| panic!("{e} after {:?}", String::from_utf8_lossy(&got)));
        got.push(b[0]);
    }
    String::from_utf8(got).unwrap()
}

#[test]
fn a_script_gets_its_answers_and_the_end() {
    let said = beside(|| socket(test_admin(None), Level::Operator, None, SILENCE), |addr| {
        [
            socat(addr, "show cli level;show cli sockets\n"),
            socat(addr, "set maxconn global 5\n"),
            socat(addr, "show cli level\nshow cli level\n"),
            // It has not ended, and may be cut: `set weight a/b 1` of a `10`.
            socat(addr, "show cli level"),
        ]
    });
    assert_eq!(said, ["operator\n\n# socket lvl processes\n\n", "Permission denied\n\n", "operator\n\n", ""]);
}

#[test]
fn an_interactive_client_goes_on_until_it_quits() {
    beside(|| socket(test_admin(None), Level::Admin, None, SILENCE), |addr| {
        let mut s = connect(addr);
        s.write_all(b"prompt\n").unwrap();
        assert_eq!(until(&mut s, "\n> "), "\n> ");
        for _ in 0..50 {
            s.write_all(b"show cli level\n").unwrap();
            assert_eq!(until(&mut s, "\n> "), "admin\n\n> ");
        }
        s.write_all(b"operator;set maxconn global 5;show cli level;quit\n").unwrap();
        assert_eq!(rest(s), "\nPermission denied\n\noperator\n\n");
    });
}

#[test]
fn nothing_is_done_before_the_token_is_said() {
    let said = beside(|| socket(test_admin(None), Level::Admin, Some(TOKEN), SILENCE), |addr| {
        [
            socat(addr, "show cli level;show info;prompt\n"),
            socat(addr, "auth guess;show cli level\n"),
            socat(addr, &format!("auth {TOKEN};show cli level\n")),
            socat(addr, &format!("auth {TOKEN};auth {TOKEN}\n")),
        ]
    });
    assert_eq!(said[0], format!("{LOCKED}\n").repeat(3));
    // One wrong word ends it.
    assert_eq!(said[1..], ["Permission denied\n\n", "\nadmin\n\n", "\nNo token is needed here.\n\n"]);
}

#[test]
fn who_is_silent_loses_the_connection_and_may_ask_for_more_time() {
    beside(|| socket(test_admin(None), Level::Operator, None, Duration::from_millis(300)), |addr| {
        let began = Instant::now();
        let mut patient = connect(addr);
        patient.write_all(b"prompt i;set timeout cli 60\n").unwrap();
        assert_eq!(until(&mut patient, "\n\n"), "\n\n");
        let half = connect(addr);
        (&half).write_all(b"show cli le").unwrap();
        for s in [connect(addr), half] {
            assert_eq!(rest(s), "");
        }
        assert!(began.elapsed() >= Duration::from_millis(290) && began.elapsed() < Duration::from_secs(4));
        patient.write_all(b"show cli level\n").unwrap();
        assert_eq!(until(&mut patient, "\n\n"), "operator\n\n");
    });
}

#[test]
fn connections_that_say_nothing_do_not_keep_others_from_an_answer() {
    beside(|| socket(test_admin(None), Level::Operator, None, Duration::from_secs(60)), |addr| {
        let mut silent: Vec<Client> = (0..MOST).map(|_| connect(addr)).collect();
        for _ in 0..5 {
            assert_eq!(socat(addr, "show cli level\n"), "operator\n\n");
            silent.push(connect(addr));
        }
        // The one that has waited longest had to go; the last one is still there.
        assert_eq!(rest(silent.remove(0)), "");
        let mut last = silent.pop().unwrap();
        last.write_all(b"show cli level\n").unwrap();
        assert_eq!(rest(last), "operator\n\n");
    });
}

/// As scripts and exporters do: all at the same moment, and again and again.
#[test]
fn many_tools_at_once_are_answered_each_time() {
    beside(|| socket(test_admin(None), Level::Operator, None, SILENCE), |addr| {
        let tools: Vec<_> = (0..32)
            .map(|_| {
                std::thread::spawn(move || {
                    for _ in 0..30 {
                        let said = socat(addr, "show info;show stat;show servers state\n");
                        assert!(said.starts_with("Name: UniProxy\n") && said.contains("\n\n# pxname,") && said.contains("\n\n1\n# be_id "), "{said}");
                    }
                })
            })
            .collect();
        tools.into_iter().for_each(|t| t.join().unwrap());
    });
}

/// Rings with more than a client reads at once.
struct Lines(Mutex<Vec<Vec<u8>>>);

impl Events for Lines {
    fn rings(&self) -> Vec<(String, String, u64)> {
        Vec::new()
    }
    fn lines(&self, ring: &str) -> Option<Vec<Vec<u8>>> {
        (ring == "ops").then(|| self.0.lock().unwrap().clone())
    }
    fn follow(&self, ring: &str, _: bool) -> Option<Follower> {
        let all = RefCell::new(self.lines(ring)?.into_iter());
        Some(Box::new(move || all.borrow_mut().by_ref().take(1).collect()))
    }
}

fn with_lines(lines: Vec<Vec<u8>>) -> Admin {
    Admin { events: Arc::new(Lines(Mutex::new(lines))), ..test_admin(None) }
}

#[test]
fn who_does_not_read_the_answer_loses_the_connection_and_the_others_do_not_wait_for_it() {
    let lines = vec![vec![b'x'; 1 << 20]; 8];
    beside(|| socket(with_lines(lines), Level::Admin, Some(TOKEN), Duration::from_millis(500)), |addr| {
        let mut slow = connect(addr);
        slow.write_all(format!("auth {TOKEN};show events ops;show cli level\n").as_bytes()).unwrap();
        assert_eq!(socat(addr, &format!("auth {TOKEN};show cli level\n")), "\nadmin\n\n");
        std::thread::sleep(Duration::from_millis(1500));
        let mut got = Vec::new();
        let _ = slow.read_to_end(&mut got);
        assert!(got.len() < 8 << 20 && !got.ends_with(b"admin\n\n"), "{}", got.len());
        // Who reads gets all of it.
        let whole = socat(addr, &format!("auth {TOKEN};show events ops;show cli level\n"));
        assert_eq!((whole.len(), whole.ends_with("\n\nadmin\n\n")), (1 + (8 << 20) + 8 + 1 + 7, true));
    });
}

#[test]
fn who_is_not_known_gets_no_more_than_a_reader_over_http() {
    let lines = vec![vec![b'x'; 1 << 20]; 8];
    beside(|| socket(with_lines(lines), Level::Admin, None, SILENCE), |addr| {
        let said = socat(addr, "show events ops;show cli level\n");
        assert!(said.len() <= MAX_UNAUTH_API_REPLY + 200, "{}", said.len());
        assert!(said.ends_with("the rest is not run\n\n"), "{}", &said[said.len() - 200..]);
    });
}

#[test]
fn a_ring_is_followed_until_a_key_is_pressed() {
    let lines: Vec<Vec<u8>> = (0..5).map(|n| format!("line {n}").into_bytes()).collect();
    beside(|| socket(with_lines(lines), Level::Operator, None, SILENCE), |addr| {
        let mut s = connect(addr);
        s.write_all(b"prompt i\n").unwrap();
        until(&mut s, "\n");
        s.write_all(b"show events ops -w\n").unwrap();
        assert_eq!(until(&mut s, "line 4\n"), "line 0\nline 1\nline 2\nline 3\nline 4\n");
        s.write_all(b"\n").unwrap();
        assert_eq!(until(&mut s, "\n"), "\n");
        s.write_all(b"show cli level\n").unwrap();
        assert_eq!(until(&mut s, "\n\n"), "operator\n\n");
        // The end of the client's side stops it, too: nobody would ever know that it has gone.
        assert_eq!(socat(addr, "show events ops -w\n").lines().count(), 5);
        assert_eq!(socat(addr, "show events nope -w\n"), "No such event sink\n\n");
        assert_eq!(socat(addr, "user;show events ops -w\n"), "\nPermission denied\n\n");
    });
}

/// `wait` gives the thread away, so the others are answered meanwhile.
#[test]
fn a_command_that_takes_long_holds_nobody_up() {
    beside(|| socket(test_admin(None), Level::Admin, None, SILENCE), |addr| {
        let long = std::thread::spawn(move || (socat(addr, "wait 1s;show cli level\n"), Instant::now()));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(socat(addr, "show cli level\n"), "admin\n\n");
        let quick = Instant::now();
        let (said, end) = long.join().unwrap();
        assert_eq!(said, "Done.\n\nadmin\n\n");
        assert!(end > quick);
    });
}
