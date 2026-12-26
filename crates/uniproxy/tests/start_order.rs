//! The order of a start: what is opened as root, who asks for the names of the servers, and which files a process in a
//! chroot reads and writes. All of it needs root, as the tests of the CI have it on Linux; elsewhere nothing is checked.

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::support::master::{PATIENCE, wait_for};
use crate::support::{BIN, Proc, api, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn is_root() -> bool {
    let is = uniproxy_io::effective_uid() == 0;
    if !is {
        eprintln!("not root: skipped");
    }
    is
}

/// An empty directory, to be a root.
struct Top(PathBuf);

impl Top {
    fn new(name: &str) -> Top {
        let dir = std::env::temp_dir().join(format!("uniproxy-start-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Top(dir)
    }
}

impl Drop for Top {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A process without a master.
fn alone(config: &Path) -> Proc {
    Proc(Command::new(BIN).arg("-c").arg(config).args(["--threads", "1", "--no-supervisor"]).spawn().unwrap())
}

/// Says `hello` to whoever connects.
fn greeter() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || l.incoming().flatten().for_each(|mut s| _ = std::io::Write::write_all(&mut s, b"hello")));
    port
}

fn hears(port: u16) -> String {
    let mut said = String::new();
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = s.read_to_string(&mut said);
    }
    said
}

/// The user of the UDP socket at this port of 127.0.0.1 or of all addresses.
#[cfg(target_os = "linux")]
fn user_of(port: u16) -> Option<u32> {
    let all = std::fs::read_to_string("/proc/net/udp").unwrap() + &std::fs::read_to_string("/proc/net/udp6").unwrap_or_default();
    let mut lines = all.lines().map(|l| l.split_whitespace().collect::<Vec<_>>());
    lines.find(|l| l.get(1).is_some_and(|at| at.ends_with(&format!(":{port:04X}")))).and_then(|l| l.get(7)?.parse().ok())
}

/// Whoever answers for a name speaks with a process that has no rights.
#[cfg(target_os = "linux")]
#[test]
fn as_root_names_are_asked_for_by_the_user_of_the_worker() {
    if !is_root() {
        return;
    }
    for extra in ["", ", chroot: "] {
        let top = Top::new("names");
        let chroot = if extra.is_empty() { String::new() } else { format!("{extra}{}", top.0.display()) };
        let dns = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        dns.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let text = format!(
            "run: {{ user: nobody{chroot} }}\ndns: {{ servers: \"{}\" }}\ntcp:\n  - {{ listen: \"127.0.0.1:{}\", to: \"app.test:80\", health: off }}\n",
            dns.local_addr().unwrap(),
            free_port()
        );
        let _running = start(&write_config("start-names", &text));
        let nobody = uniproxy_io::privs::lookup_user("nobody").unwrap().uid;
        for _ in 0..2 {
            let (_, from) = dns.recv_from(&mut [0; 512]).unwrap();
            assert_eq!(user_of(from.port()), Some(nobody), "{chroot}");
        }
    }
}

/// The system would find none of its files in there.
#[test]
fn as_root_the_system_is_asked_for_names_before_a_chroot() {
    if !is_root() {
        return;
    }
    let (top, port, to) = (Top::new("system"), free_port(), greeter());
    let text = format!("run: {{ chroot: {} }}\ndns: {{ accept: ipv4 }}\ntcp:\n  - {{ listen: \"127.0.0.1:{port}\", to: \"localhost:{to}\", health: off }}\n", top.0.display());
    let _running = start(&write_config("start-chroot-names", &text));
    drop(crate::support::connect(port));
    let began = Instant::now();
    while hears(port) != "hello" {
        assert!(began.elapsed() < Duration::from_secs(15), "the server has no address");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// They are not known yet when the logs are opened; and one that nobody finds stops the start all the same.
#[test]
fn as_root_the_names_of_log_servers_are_looked_up_as_another_user() {
    if !is_root() {
        return;
    }
    let logs = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    logs.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let (port, to) = (free_port(), greeter());
    let text = |target: &str| format!("run: {{ user: nobody }}\nlog: {{ access: off, targets: [\"{target} local0\"] }}\ntcp:\n  - {{ listen: \"127.0.0.1:{port}\", to: \"127.0.0.1:{to}\", health: off }}\n");
    let running = start(&write_config("start-log-names", &text(&format!("udp4@localhost:{}", logs.local_addr().unwrap().port()))));
    drop(crate::support::connect(port));
    assert_eq!(hears(port), "hello");
    let n = logs.recv(&mut [0; 2048]).expect("a line of the log");
    assert!(n > 0);
    drop(running);
    let out = Command::new(BIN).arg("-c").arg(write_config("start-log-nobody", &text("udp@logs.invalid:514"))).args(["--threads", "1"]).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && said.contains("running as nobody") && said.contains(":2:31: неверная директива log: ") && said.contains("logs.invalid"), "{said}");
}

/// A site with one server, `top` before it.
fn site(name: &str, top: &str) -> (PathBuf, u16, u16) {
    let (port, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{ http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\" }}\napi: {{ token: {TOKEN} }}\n{top}\
         sites:\n  \"*\":\n    tls: off\n    routes:\n      - {{ name: app, guid: app-route, path: \"/*\", to: [{{ addr: \"127.0.0.1:1\", name: a, weight: 100 }}], health: off }}\n"
    );
    (write_config(name, &text), port, admin)
}

/// What is written in a chroot is read there by the next one, with a master and without.
#[test]
fn as_root_the_counters_are_read_where_they_are_written() {
    if !is_root() {
        return;
    }
    for with_master in [true, false] {
        let top = Top::new("counters");
        let run = |requests: usize| {
            let (config, port, admin) = site("start-counters", &format!("run: {{ chroot: {} }}\nstats_file: /counters.stats\n", top.0.display()));
            let running = if with_master { start(&config) } else { alone(&config) };
            (0..requests).for_each(|_| _ = crate::support::get(port, "/"));
            let said = api(admin, TOKEN, "dump stats-file");
            drop(running);
            let header = said.lines().find(|l| l.starts_with("#be ")).unwrap_or_else(|| panic!("{said}")).trim_start_matches("#be ");
            let at = header.split(',').position(|c| c == "req_tot").unwrap();
            let row = said.lines().find(|l| l.starts_with("app-route,")).unwrap_or_else(|| panic!("{said}"));
            row.split(',').nth(at).unwrap().parse::<usize>().unwrap()
        };
        assert_eq!((run(3), run(0), run(1)), (3, 3, 4), "with a master: {with_master}");
        assert!(top.0.join("counters.stats").exists());
    }
}

#[test]
fn as_root_the_state_of_the_servers_is_read_where_it_is_written() {
    if !is_root() {
        return;
    }
    let top = Top::new("state");
    let weight = |set: Option<u32>| {
        let (config, _, admin) = site("start-state", &format!("run: {{ chroot: {} }}\nserver_state: {{ file: /servers.state }}\n", top.0.display()));
        let _running = alone(&config);
        if let Some(weight) = set {
            assert_eq!(api(admin, TOKEN, &format!("set server app/a weight {weight}")), "");
        }
        let state = api(admin, TOKEN, "show servers state app");
        state.lines().find(|l| l.split(' ').nth(3) == Some("a")).and_then(|l| l.split(' ').nth(7)).map(str::to_owned)
    };
    assert_eq!(weight(Some(7)).as_deref(), Some("7"));
    assert_eq!(weight(None).as_deref(), Some("7"));
    assert!(top.0.join("servers.state").exists());
}

/// The number will be another process's one day.
#[test]
fn as_root_no_number_stays_in_the_pid_file() {
    if !is_root() {
        return;
    }
    for more in ["user: nobody", "chroot: "] {
        let (top, root) = (Top::new("pid"), Top::new("pid-root"));
        let more = if more.ends_with(' ') { format!("{more}{}", root.0.display()) } else { more.to_owned() };
        let path = top.0.join("uniproxy.pid");
        let (config, port, _) = site("start-pid", &format!("run: {{ pidfile: {}, {more} }}\n", path.display()));
        let running = alone(&config);
        drop(crate::support::connect(port));
        // (It is written when the ports are open: a second start by mistake ends before that.)
        wait_for("the pid file", PATIENCE, || std::fs::read_to_string(&path).is_ok_and(|text| !text.is_empty()));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{}\n", running.0.id()), "{more}");
        drop(running);
        assert_eq!(std::fs::read_to_string(&path).unwrap_or_default(), "", "{more}");
    }
}
