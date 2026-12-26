//! Datagrams through the whole program: its configuration, the master over a crash and a reload, the
//! statistics, the runtime API and the log.

use std::collections::HashSet;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::support::master::{Master, PATIENCE, wait_for};
use crate::support::{BIN, api, get, start_on_one, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// A server that says `name` before what it was told, and remembers from which addresses it was asked. It is
/// silent to what begins with `quiet`.
struct Server {
    addr: SocketAddr,
    seen: Arc<Mutex<HashSet<SocketAddr>>>,
}

fn server(name: &'static str) -> Server {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (addr, seen) = (s.local_addr().unwrap(), Arc::new(Mutex::new(HashSet::new())));
    let to = seen.clone();
    std::thread::spawn(move || {
        let mut buf = [0; 4096];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            to.lock().unwrap().insert(from);
            if !buf[..n].starts_with(b"quiet") {
                let _ = s.send_to(&[name.as_bytes(), &buf[..n]].concat(), from);
            }
        }
    });
    Server { addr, seen }
}

/// A port that is free for connections and for datagrams. They are looked for before the first program of a
/// test starts: one that is started at that moment would get the socket that looks, and keep the port.
fn free_port() -> u16 {
    static PORTS: LazyLock<Mutex<Vec<u16>>> = LazyLock::new(|| {
        let is_free = |port: &u16| UdpSocket::bind(("127.0.0.1", *port)).is_ok() && UdpSocket::bind(("::", *port)).is_ok();
        Mutex::new(std::iter::repeat_with(crate::support::free_port).filter(is_free).take(60).collect())
    });
    PORTS.lock().unwrap().pop().unwrap()
}

struct Client(UdpSocket);

fn client(port: u16) -> Client {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.connect(("127.0.0.1", port)).unwrap();
    Client(s)
}

impl Client {
    fn hears(&self, within: Duration) -> Option<String> {
        self.0.set_read_timeout(Some(within)).unwrap();
        let mut buf = [0; 4096];
        self.0.recv(&mut buf).ok().map(|n| String::from_utf8_lossy(&buf[..n]).into_owned())
    }

    fn asks(&self, what: &str) -> String {
        self.0.send(what.as_bytes()).unwrap();
        self.hears(PATIENCE).unwrap_or_else(|| panic!("no answer to {what}"))
    }

    /// Asks until somebody answers: a proxy that has just begun may not listen yet.
    fn asks_until(&self, what: &str) -> String {
        let since = Instant::now();
        loop {
            // (The port may be closed still, which the next call says.)
            let _ = self.0.send(what.as_bytes());
            if let Some(said) = self.hears(Duration::from_millis(100)) {
                return said;
            }
            assert!(since.elapsed() < PATIENCE, "no answer to {what}");
        }
    }
}

impl Client {
    /// Asks until it hears `answer`. What was on its way to a server at the moment in which that one was taken away is answered by
    /// nobody, and whoever speaks UDP asks again.
    fn asks_for(&self, what: &str, answer: &str) {
        let since = Instant::now();
        loop {
            self.0.send(what.as_bytes()).unwrap();
            if self.hears(Duration::from_millis(500)).as_deref() == Some(answer) {
                break;
            }
            assert!(since.elapsed() < PATIENCE, "no {answer} to {what}");
        }
        // (An answer to an earlier try is none to what is asked next.)
        while self.hears(Duration::from_millis(20)).is_some() {}
    }
}

/// A configuration with an admin port.
fn config(tag: &str, admin: u16, udp: &str) -> PathBuf {
    let text = format!("listen: {{ admin: \"127.0.0.1:{admin}\" }}\napi: {{ token: {TOKEN} }}\nrun: {{ hard_stop_after: 20s }}\nudp:\n{udp}");
    write_config(tag, &text)
}

/// The values of a row of `show stat`, by the names of the columns.
fn stat(admin: u16, proxy: &str, row: &str, columns: &[&str]) -> Vec<String> {
    let all = api(admin, TOKEN, "show stat");
    let mut lines = all.lines();
    let names: Vec<&str> = lines.next().unwrap().trim_start_matches("# ").split(',').collect();
    let line = lines.find(|l| l.starts_with(&format!("{proxy},{row},"))).unwrap_or_else(|| panic!("no {proxy}/{row}:\n{all}"));
    let values: Vec<&str> = line.split(',').collect();
    columns.iter().map(|c| values[names.iter().position(|n| n == c).unwrap()].to_owned()).collect()
}

#[test]
fn the_operator_sees_and_steers_a_listener_like_the_others() {
    let (port, admin, a, b) = (free_port(), free_port(), server("a"), server("b"));
    let udp = format!("  - listen: \"127.0.0.1:{port}\"\n    name: dns\n    log: false\n    to: [{{addr: \"{}\", name: s1, on_marked_down: shutdown-sessions}}, {{addr: \"{}\", name: s2}}]\n    balance: first\n", a.addr, b.addr);
    let _p = start_on_one(&config("udp-operator", admin, &udp));
    let c = client(port);
    assert_eq!(c.asks_until("x"), "ax");
    assert_eq!(c.asks("yy"), "ayy");

    assert_eq!(stat(admin, "udp:dns", "FRONTEND", &["scur", "mode"]), ["1", "tcp"]);
    assert_eq!(stat(admin, "udp:dns", "s1", &["scur", "status"])[0], "1");
    let up: u64 = stat(admin, "udp:dns", "s1", &["bin"])[0].parse().unwrap();
    assert!(up >= 3, "{up}");
    let metrics = get(admin, "/metrics");
    for says in ["uniproxy_udp_datagrams_total{frontend=\"udp:dns\",direction=\"out\"}", "uniproxy_udp_lost_total{frontend=\"udp:dns\",reason=\"sessions\"} 0"] {
        assert!(metrics.contains(says), "{says}\n{metrics}");
    }
    let shown = api(admin, TOKEN, "show sess");
    let mine = c.0.local_addr().unwrap().to_string();
    assert!(shown.contains(&mine) && shown.contains("udp:dns"), "{shown}");
    assert!(api(admin, TOKEN, "show servers state").contains("udp:dns"));

    // Its sessions end with the server, and the client is at the other one with its next word.
    assert_eq!(api(admin, TOKEN, "set server udp:dns/s1 state maint").trim(), "");
    c.asks_for("z", "bz");
    assert_eq!(api(admin, TOKEN, "set server udp:dns/s1 state ready").trim(), "");
    assert_eq!(client(port).asks("z"), "az");

    // A server that comes later.
    let late = server("c");
    let refused = api(admin, TOKEN, &format!("add server udp:dns/s3 {} ssl", late.addr));
    assert!(refused.contains("cannot have"), "{refused}");
    let added = api(admin, TOKEN, &format!("add server udp:dns/s3 {}", late.addr));
    assert!(added.contains("registered"), "{added}");
    for command in ["enable server udp:dns/s3", "set server udp:dns/s1 state maint", "set server udp:dns/s2 state maint"] {
        assert_eq!(api(admin, TOKEN, command).trim(), "", "{command}");
    }
    assert_eq!(client(port).asks("late"), "clate");

    assert_eq!(api(admin, TOKEN, "disable frontend udp:dns").trim(), "");
    let turned_away = client(port);
    turned_away.0.send(b"x").unwrap();
    assert_eq!(turned_away.hears(Duration::from_millis(200)), None);
    assert!(get(admin, "/metrics").contains("uniproxy_udp_lost_total{frontend=\"udp:dns\",reason=\"closed\"} 1"));
}

#[test]
fn a_line_of_the_log_says_how_a_session_went() {
    let (port, admin, a) = (free_port(), free_port(), server(""));
    let log = write_config("udp-log-out", "");
    let udp = format!("  - listen: \"127.0.0.1:{port}\"\n    timeout: 300ms\n    responses: 1\n    to: \"{}\"\nlog: {{ access: {log:?}, tcp_format: json }}\n", a.addr);
    let _p = start_on_one(&config("udp-log", admin, &udp));
    let c = client(port);
    c.asks_until("warm");
    assert_eq!(c.asks("hello"), "hello");
    c.0.send(b"quiet!").unwrap();
    let find = |what: &str| std::fs::read_to_string(&log).unwrap().lines().find(|l| l.contains(what)).map(str::to_owned);
    wait_for("both are written", PATIENCE, || find("\"bytes_in\":5,").is_some() && find("\"bytes_in\":6,").is_some());
    let (good, bad) = (find("\"bytes_in\":5,").unwrap(), find("\"bytes_in\":6,").unwrap());
    let server = format!("\"server\":\"{}\"", a.addr);
    for part in ["\"bytes_out\":5", "\"datagrams_in\":1,\"datagrams_out\":1", "\"termination\":\"--\"", &server, &format!("\"frontend\":\"udp:127.0.0.1:{port}\"")] {
        assert!(good.contains(part), "{part}: {good}");
    }
    assert!(bad.contains("\"datagrams_out\":0") && bad.contains("\"termination\":\"sD\""), "{bad}");
}

#[test]
fn a_check_takes_what_is_right_and_names_what_is_not() {
    let check = |text: &str| {
        let out = Command::new(BIN).arg("--check").arg("-c").arg(write_config("udp-check", text)).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let with = |more: &str| check(&format!("udp:\n  - listen: \"127.0.0.1:53\"\n    to: \"10.0.0.1:53\"\n{more}"));
    let good = with("    balance: hash req.payload(0,4)\n    acls: {lan: \"src 10.0.0.0/8\"}\n    tcp_request: [\"connection reject unless lan\"]\n    health: {dns: example.org}\n");
    assert!(good.0, "{}", good.1);
    for (more, says) in [
        ("    tcp_request: [\"connection reject if nobody\"]\n", "nobody"),
        ("    balance: hash nothing(1)\n", "nothing"),
        ("    responses: x\n", "responses"),
        ("    tcp_request: [\"connection track-sc0 src table missing\"]\n", "missing"),
    ] {
        let (is_good, said) = with(more);
        assert!(!is_good && said.contains(says), "{more}{said}");
    }
}

/// The master has the port all the time, so nobody hears that it is closed.
#[test]
fn a_worker_that_dies_costs_its_sessions_and_no_client_has_to_do_anything() {
    let (port, admin, a) = (free_port(), free_port(), server(""));
    let m = Master::start(&config("udp-crash", admin, &format!("  - {{ listen: \"127.0.0.1:{port}\", log: false, to: \"{}\" }}\n", a.addr)));
    let clients: Vec<Client> = (0..5).map(|_| client(port)).collect();
    clients.iter().for_each(|c| assert_eq!(c.asks("before"), "before"));
    m.crash();
    clients.iter().for_each(|c| assert_eq!(c.asks("after"), "after"));
    assert_eq!(a.seen.lock().unwrap().len(), 10, "each has a new session");
}

#[test]
fn a_stop_waits_for_the_answers_and_not_for_those_who_are_silent() {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (port, admin, to) = (free_port(), free_port(), s.local_addr().unwrap());
    let mut m = Master::start(&config("udp-stop", admin, &format!("  - {{ listen: \"127.0.0.1:{port}\", log: false, to: \"{to}\" }}\n")));
    let c = client(port);
    c.0.send(b"slow").unwrap();
    let from = s.recv_from(&mut [0; 16]).unwrap().1;
    let since = Instant::now();
    crate::support::master::kill("-TERM", m.pid());
    m.hears("graceful shutdown");
    std::thread::sleep(Duration::from_millis(200));
    s.send_to(b"done", from).unwrap();
    assert_eq!(c.hears(PATIENCE).as_deref(), Some("done"));
    assert!(m.process.0.wait().unwrap().success());
    assert!(since.elapsed() < Duration::from_secs(8), "{:?}: a session has 60 s, and the process 20", since.elapsed());
}

/// A listener for all addresses: the answer comes from the one that was asked.
#[test]
fn many_clients_on_all_threads_have_their_own_answers() {
    let (port, admin, a) = (free_port(), free_port(), server(""));
    let m = Master::start(&config("udp-many", admin, &format!("  - {{ listen: \":{port}\", log: false, to: \"{}\", name: all }}\n", a.addr)));
    let clients: Vec<Client> = (0..60).map(|_| client(port)).collect();
    for round in 0..3 {
        for (i, c) in clients.iter().enumerate() {
            c.0.send(format!("{round}/{i}").as_bytes()).unwrap();
        }
        for (i, c) in clients.iter().enumerate() {
            assert_eq!(c.hears(PATIENCE), Some(format!("{round}/{i}")));
        }
    }
    assert_eq!(a.seen.lock().unwrap().len(), 60);
    assert_eq!(stat(admin, "udp:all", "FRONTEND", &["scur", "stot"]), ["60", "60"]);
    drop(m);
}

/// The server goes on talking to the same port, so it does not even notice.
#[test]
fn a_reload_keeps_every_session_with_its_socket() {
    let (port, admin, a, b) = (free_port(), free_port(), server("a"), server("b"));
    let of = |more: &str| {
        let udp = format!("  - listen: \"127.0.0.1:{port}\"\n    log: false\n    name: all\n    to: [{{addr: \"{}\", name: s1}}, {{addr: \"{}\", name: s2}}]\n{more}", a.addr, b.addr);
        config("udp-reload", admin, &udp)
    };
    let m = Master::start(&of(""));
    // More than one message between the workers takes.
    let clients: Vec<Client> = (0..150).map(|_| client(port)).collect();
    let first: Vec<String> = clients.iter().map(|c| c.asks("")).collect();
    let ports = || a.seen.lock().unwrap().len() + b.seen.lock().unwrap().len();
    assert_eq!(ports(), 150);
    for round in 1..=3 {
        // With another order of the servers, too: they go by their names.
        of(if round == 2 { "    timeout: 50s\n    balance: source\n" } else { "" });
        m.reload();
        for (c, server) in clients.iter().zip(&first) {
            assert_eq!(c.asks("again"), format!("{server}again"), "{round}");
        }
        assert_eq!(ports(), 150, "{round}: nobody has a new port");
    }
    assert_eq!(stat(admin, "udp:all", "FRONTEND", &["scur"]), ["150"]);
    wait_for("the old workers have ended", PATIENCE, || m.times("all connections finished; exiting") == 3);
}

/// Those who have been answered have the first claim, however long ago the others came.
#[test]
fn a_reload_with_a_lower_limit_keeps_those_who_talk() {
    let (port, admin, a) = (free_port(), free_port(), server(""));
    let of = |most: u32| {
        let udp = format!("  - {{ listen: \"127.0.0.1:{port}\", log: false, name: all, to: \"{}\", max_sessions: {most} }}\n", a.addr);
        config("udp-reload-fewer", admin, &udp)
    };
    let m = Master::start(&of(60));
    let silent = |n: usize| {
        let before = a.seen.lock().unwrap().len();
        (0..n).for_each(|_| _ = client(port).0.send(b"quiet").unwrap());
        wait_for("they have sessions", PATIENCE, || a.seen.lock().unwrap().len() == before + n);
    };
    client(port).asks_until("");
    silent(20);
    let talk: Vec<Client> = (0..6).map(|_| client(port)).collect();
    talk.iter().for_each(|c| assert_eq!(c.asks("x"), "x"));
    silent(20);
    let ports = a.seen.lock().unwrap().len();
    of(8);
    m.reload();
    talk.iter().for_each(|c| assert_eq!(c.asks("again"), "again"));
    assert_eq!(a.seen.lock().unwrap().len(), ports, "nobody has a new port");
    assert_eq!(stat(admin, "udp:all", "FRONTEND", &["scur"]), ["8"]);
}

/// While clients talk without a pause.
#[test]
fn a_reload_loses_no_datagram() {
    let (port, admin, a) = (free_port(), free_port(), server(""));
    let m = Master::start(&config("udp-lossless", admin, &format!("  - {{ listen: \"127.0.0.1:{port}\", log: false, to: \"{}\" }}\n", a.addr)));
    let talk = |id: usize| {
        std::thread::spawn(move || {
            let (c, since, mut n) = (client(port), Instant::now(), 0);
            while since.elapsed() < Duration::from_secs(4) {
                let what = format!("{id}/{n}");
                assert_eq!(c.asks(&what), what);
                n += 1;
            }
            n
        })
    };
    let talks: Vec<_> = (0..8).map(talk).collect();
    for _ in 0..3 {
        std::thread::sleep(Duration::from_millis(500));
        m.reload();
    }
    let all: usize = talks.into_iter().map(|t| t.join().unwrap()).sum();
    assert!(all > 100, "{all}");
    assert_eq!(a.seen.lock().unwrap().len(), 8);
}

#[test]
fn a_reload_ends_the_sessions_of_what_is_gone() {
    let (stays, goes, admin, a, b) = (free_port(), free_port(), free_port(), server("a"), server("b"));
    let of = |udp: &str| config("udp-gone", admin, udp);
    let one = |port: u16, to: SocketAddr, more: &str| format!("  - {{ listen: \"127.0.0.1:{port}\", log: false, to: \"{to}\"{more} }}\n");
    let m = Master::start(&of(&(one(stays, a.addr, "") + &one(goes, a.addr, ""))));
    let (x, y) = (client(stays), client(goes));
    assert_eq!((x.asks("1"), y.asks("1")), ("a1".into(), "a1".into()));

    // The one listener has another server now, and the other one is no more.
    of(&one(stays, b.addr, ""));
    m.reload();
    x.asks_for("2", "b2");
    wait_for("the port is free", Duration::from_secs(3), || UdpSocket::bind(("127.0.0.1", goes)).is_ok());

    // A listener that is new does not wait for anybody.
    of(&(one(stays, b.addr, ", tcp_request: [\"connection reject if { src 127.0.0.1 }\"]") + &one(goes, b.addr, "")));
    m.reload();
    let since = Instant::now();
    assert_eq!(client(goes).asks("3"), "b3");
    assert!(since.elapsed() < Duration::from_secs(1), "{:?}", since.elapsed());
    x.0.send(b"3").unwrap();
    assert_eq!(x.hears(Duration::from_millis(300)), None, "the new rules are for those who were there as well");
}

/// A configuration that is wrong changes nothing, also not for the next reload.
#[test]
fn sessions_survive_a_reload_that_fails() {
    let (port, taken, admin, a) = (free_port(), free_port(), free_port(), server(""));
    let good = format!("  - {{ listen: \"127.0.0.1:{port}\", log: false, to: \"{}\" }}\n", a.addr);
    let m = Master::start(&config("udp-fails", admin, &good));
    let c = client(port);
    assert_eq!(c.asks("1"), "1");
    let _other = UdpSocket::bind(("127.0.0.1", taken)).unwrap();
    config("udp-fails", admin, &format!("{good}  - {{ listen: \"127.0.0.1:{taken}\", to: \"{}\" }}\n", a.addr));
    super::support::master::kill("-HUP", m.pid());
    m.hears("reload failed");
    assert_eq!(c.asks("2"), "2");
    config("udp-fails", admin, &good);
    m.reload();
    assert_eq!(c.asks("3"), "3");
    assert_eq!(a.seen.lock().unwrap().len(), 1);
}

/// Also when nothing of UDP is left: who takes the port next must not share it.
#[test]
fn the_last_listener_that_a_reload_removes_gives_its_port_back() {
    let (port, admin, a) = (free_port(), free_port(), server(""));
    let udp = format!("  - {{ listen: \"127.0.0.1:{port}\", log: false, to: \"{}\" }}\n", a.addr);
    let m = Master::start(&config("udp-last", admin, &udp));
    let c = client(port);
    assert_eq!(c.asks("1"), "1");
    write_config("udp-last", &format!("listen: {{ admin: \"127.0.0.1:{admin}\" }}\nlog: {{ access: off }}\ntcp:\n  - {{ listen: \"127.0.0.1:{}\", to: \"127.0.0.1:1\", health: off }}\n", free_port()));
    m.reload();
    let since = Instant::now();
    // (It talks on, which would keep the old worker for 20 s.)
    wait_for("the port is free", Duration::from_secs(5), || {
        let _ = c.0.send(b"x");
        UdpSocket::bind(("127.0.0.1", port)).is_ok()
    });
    assert!(since.elapsed() < Duration::from_secs(3), "{:?}", since.elapsed());
}

/// The tables count sessions as they count connections.
#[test]
fn rules_and_tables_know_the_sessions_and_checks_know_the_servers() {
    let (port, admin, good) = (free_port(), free_port(), server(""));
    let udp = format!(
        "  - listen: \"127.0.0.1:{port}\"\n    name: t\n    log: false\n    to: [\"127.0.0.1:1\", \"{}\"]\n    health: {{ udp: {{ send: hello, contains: ell }}, every: 50ms, fall: 1, init_state: down }}\n    \
         tcp_request: [\"connection track-sc0 src table per_src\", \"connection reject if {{ sc0_conn_cur gt 3 }}\"]\nstick_tables:\n  per_src: {{ type: ip, size: 1k, expire: 1m, store: [conn_cur, bytes_in_cnt] }}\n",
        good.addr
    );
    let _p = start_on_one(&config("udp-rules", admin, &udp));
    let clients: Vec<Client> = (0..5).map(|_| client(port)).collect();
    assert_eq!(clients[0].asks_until("0"), "0");
    let status = |server: &str| stat(admin, "udp:t", server, &["status"])[0].clone();
    assert!(status("127.0.0.1:1").starts_with("DOWN") && status(&good.addr.to_string()).starts_with("UP"));
    for c in &clients[1..3] {
        assert_eq!(c.asks("x"), "x");
    }
    for c in &clients[3..] {
        c.0.send(b"x").unwrap();
        assert_eq!(c.hears(Duration::from_millis(100)), None);
    }
    assert!(get(admin, "/metrics").contains("uniproxy_udp_lost_total{frontend=\"udp:t\",reason=\"rules\"} 2"));
    let table = api(admin, TOKEN, "show table per_src");
    assert!(table.contains("conn_cur=3") && table.contains("bytes_in_cnt=3"), "{table}");
}
