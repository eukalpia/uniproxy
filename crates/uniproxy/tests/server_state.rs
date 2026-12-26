//! The state of the servers across a reload and a restart (`server_state`). The real program
//! runs: the master, its workers, the admin endpoint, and HTTP servers that say who they are.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use crate::support::{BIN, Proc, api, connect, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// An HTTP server that says `name`. Its `/check` answers 200 while `check_ok`, else 500; every
/// other request is counted in `hits`.
fn serve(name: &'static str, check_ok: Arc<AtomicBool>, hits: Arc<AtomicUsize>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let (check_ok, hits) = (check_ok.clone(), hits.clone());
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while matches!(s.read(&mut byte), Ok(1)) {
                    head.push(byte[0]);
                    if !head.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let path = String::from_utf8_lossy(&head).split_whitespace().nth(1).unwrap_or("/").to_owned();
                    head.clear();
                    let (status, body) = if path.starts_with("/check") {
                        (if check_ok.load(SeqCst) { 200 } else { 500 }, "")
                    } else {
                        hits.fetch_add(1, SeqCst);
                        (200, name)
                    };
                    let answer = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    if s.write_all(answer.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// A server that says `name`, always healthy, and not counted.
fn says(name: &'static str) -> u16 {
    serve(name, Arc::new(AtomicBool::new(true)), Arc::default())
}

/// The names of the servers that answer 40 requests, each on a connection of its own.
fn who(port: u16) -> BTreeSet<String> {
    (0..40)
        .map(|_| {
            let mut s = connect(port);
            s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
            let mut said = String::new();
            s.read_to_string(&mut said).unwrap();
            said.split_once("\r\n\r\n").expect("a head").1.to_owned()
        })
        .collect()
}

fn until(what: &str, done: impl Fn() -> bool) {
    let by = Instant::now() + Duration::from_secs(15);
    while !done() {
        assert!(Instant::now() < by, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The processes that are children of `master`: its workers.
fn workers(master: u32) -> Vec<u32> {
    let out = Command::new("pgrep").args(["-P", &master.to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.trim().parse().ok()).collect()
}

/// SIGHUP, and the reload is over when the worker that was running has gone.
fn reload(p: &Proc) {
    let master = p.0.id();
    let old = workers(master);
    assert_eq!(old.len(), 1, "one worker before the reload");
    assert!(Command::new("kill").args(["-HUP", &master.to_string()]).status().unwrap().success());
    until("the reload ends", || matches!(workers(master).as_slice(), [only] if !old.contains(only)));
}

/// The fields of one row of `show servers state <backend>`, by server name.
fn row(state: &str, server: &str) -> Vec<String> {
    let line = state.lines().find(|l| l.split(' ').nth(3) == Some(server)).unwrap_or_else(|| panic!("no {server} in {state}"));
    line.split(' ').map(str::to_owned).collect()
}

/// The fields that a reload must keep: the admin state, the weight and the address and port.
fn kept(state: &str, server: &str) -> (String, String, String, String) {
    let r = row(state, server);
    (r[6].clone(), r[7].clone(), r[4].clone(), r[18].clone())
}

const ADDR_LINE: &str = "listen: {http: \"127.0.0.1:{port}\", https: off, admin: \"127.0.0.1:{admin}\"}";

/// A site `app` with the servers `to` (name and port), and these lines of its own.
struct Site {
    port: u16,
    admin: u16,
    _running: Option<Proc>,
}

impl Site {
    fn text(port: u16, admin: u16, top: &str, to: &[(&str, u16)], health: &str) -> String {
        let to: Vec<String> = to.iter().map(|(name, p)| format!("{{addr: \"127.0.0.1:{p}\", name: {name}}}")).collect();
        format!(
            "{}\napi: {{token: {TOKEN}}}\n{top}sites:\n  \"*\":\n    tls: off\n    routes:\n      - name: app\n        path: \"/*\"\n        to: [{}]\n        {health}\n",
            ADDR_LINE.replace("{port}", &port.to_string()).replace("{admin}", &admin.to_string()),
            to.join(", ")
        )
    }

    fn start(name: &str, to: &[(&str, u16)], health: &str, top: &str) -> Site {
        let (port, admin) = (free_port(), free_port());
        let config = write_config(name, &Site::text(port, admin, top, to, health));
        Site { port, admin, _running: Some(start(&config)) }
    }

    fn api(&self, command: &str) -> String {
        api(self.admin, TOKEN, command)
    }

    fn proc(&self) -> &Proc {
        self._running.as_ref().unwrap()
    }

    /// Stops the process: the state is saved when it is set to.
    fn stop(&mut self) {
        self._running = None;
    }
}

/// A path of a file of this test, not there yet.
fn file_of(name: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.state", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// A line of the file for server `server` at `port`, with weight `weight`.
fn state_line(server: &str, port: u16, weight: u32) -> String {
    format!("3 app 1 {server} 127.0.0.1 2 0 {weight} 1 1 0 0 0 0 0 0 0 - {port} - 0 0 - - 0\n")
}

/// The order of the workers and the file is the one the reload needs: what the old one had is what
/// the new one has. Admin state, weight and address are set by the API; the file keeps them.
#[test]
fn weight_drain_maint_and_an_address_set_by_the_api_survive_a_reload() {
    let (pa, pb, pc, moved) = (says("a"), says("b"), says("c"), says("moved"));
    let file = file_of("kept");
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let site = Site::start("kept", &[("a", pa), ("b", pb), ("c", pc)], "health: off", &top);
    assert_eq!(site.api("set server app/a weight 7"), "");
    assert_eq!(site.api("set server app/b state maint"), "");
    assert_eq!(site.api("set server app/c state drain"), "");
    assert!(site.api(&format!("set server app/a addr 127.0.0.1 port {moved}")).contains("port changed"));
    let before = site.api("show servers state app");
    let (a, b, c) = (kept(&before, "a"), kept(&before, "b"), kept(&before, "c"));
    assert_eq!(a.1, "7");
    assert_eq!(a.3, moved.to_string());
    assert_eq!(b.0, "1", "maintenance by the API");
    assert_eq!(c.0, "8", "drain by the API");

    reload(site.proc());

    let after = site.api("show servers state app");
    assert_eq!((kept(&after, "a"), kept(&after, "b"), kept(&after, "c")), (a, b, c));
    assert_eq!(who(site.port), names(&["moved"]), "the moved server takes all: b is in maintenance, c drains");
}

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// A server that its check has marked down stays down in the new process, and nothing is sent to
/// it there until a check says otherwise. Its requests are counted where it is.
#[test]
fn a_server_down_by_its_check_stays_down_for_the_new_process() {
    stays_down("down", "");
}

/// The new process learns only on its way where such a server is.
#[test]
fn a_server_that_has_a_name_stays_down_as_well() {
    stays_down("down-named", "localhost");
}

/// `host`: how the configuration calls the servers.
fn stays_down(name: &str, host: &str) {
    let (ok_check, dead_check) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(false)));
    let (dead_hits, ok_hits) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let ok = serve("ok", ok_check, ok_hits);
    let dead = serve("dead", dead_check.clone(), dead_hits.clone());
    let file = file_of(name);
    let top = format!("server_state: {{file: \"{}\"}}\ndns: {{accept: ipv4}}\n", file.display());
    // The second server is checked half an interval after the first: a new process has not
    // checked it yet during the first requests.
    let health = "health: {path: /check, every: 2s, rise: 1, fall: 1, init_state: fully-up}";
    let (port, admin) = (free_port(), free_port());
    let mut text = Site::text(port, admin, &top, &[("ok", ok), ("dead", dead)], health);
    if !host.is_empty() {
        text = text.replace(&format!("127.0.0.1:{ok}"), &format!("{host}:{ok}")).replace(&format!("127.0.0.1:{dead}"), &format!("{host}:{dead}"));
    }
    let mut site = Site { port, admin, _running: Some(start(&write_config(name, &text))) };
    until("dead is down", || site.api("show servers state app").lines().any(|l| l.split(' ').nth(3) == Some("dead") && l.split(' ').nth(5) == Some("0")));
    let hits_before = dead_hits.load(SeqCst);

    reload(site.proc());
    let state = site.api("show servers state app");
    assert_eq!(row(&state, "dead")[5], "0", "down, as the old process had it: {state}");
    assert_eq!(who(site.port), names(&["ok"]));
    assert_eq!(dead_hits.load(SeqCst), hits_before, "nothing went to it");

    dead_check.store(true, SeqCst);
    until("a check brings it back", || row(&site.api("show servers state app"), "dead")[5] == "2");
    site.stop();
}

/// The text of a configuration with the site `app` and these servers, `(name, port, weight)`.
fn config_text(port: u16, admin: u16, top: &str, servers: &[(&str, u16, u32)], health: &str) -> String {
    let to: Vec<String> = servers.iter().map(|(n, p, w)| format!("{{addr: \"127.0.0.1:{p}\", name: {n}, weight: {w}}}")).collect();
    format!(
        "{}\napi: {{token: {TOKEN}}}\n{top}sites:\n  \"*\":\n    tls: off\n    routes:\n      - name: app\n        path: \"/*\"\n        to: [{}]\n        {health}\n",
        ADDR_LINE.replace("{port}", &port.to_string()).replace("{admin}", &admin.to_string()),
        to.join(", ")
    )
}

/// A weight that the configuration changed is the configuration's; one it did not change is the
/// one that the operator set at run time.
#[test]
fn a_weight_changed_in_the_configuration_wins_over_the_saved_one() {
    let (pa, pb) = (says("a"), says("b"));
    let (port, admin) = (free_port(), free_port());
    let file = file_of("weights");
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let config = write_config("weights", &config_text(port, admin, &top, &[("a", pa, 5), ("b", pb, 2)], "health: off"));
    let running = start(&config);
    assert_eq!(api(admin, TOKEN, "set server app/a weight 9"), "");
    assert_eq!(api(admin, TOKEN, "set server app/b weight 9"), "");
    std::fs::write(&config, config_text(port, admin, &top, &[("a", pa, 3), ("b", pb, 2)], "health: off")).unwrap();

    reload(&running);

    let state = api(admin, TOKEN, "show servers state app");
    assert_eq!(row(&state, "a")[7], "3", "the configuration changed its weight: it wins: {state}");
    assert_eq!(row(&state, "b")[7], "9", "the configuration did not change it: the saved one stays: {state}");
}

/// A file that cannot be used stops nothing: the servers start as the configuration has them.
#[test]
fn a_broken_state_file_never_stops_the_start() {
    let pa = says("a");
    let dir = file_of("broken-dir");
    std::fs::create_dir_all(&dir).unwrap();
    let garbage = file_of("garbage");
    std::fs::write(&garbage, "hello\n3 app 1 a 127.0.0.1 2 0 9 1 0 0 0 0 0 0 0 0 0 - 1 - 0 0 - - 0\n").unwrap();
    let huge = file_of("huge");
    std::fs::File::create(&huge).unwrap().set_len(100 << 20).unwrap();
    let cut = file_of("cut");
    // Cut in the middle of the line of `a`: that line is not valid, so `a` keeps its weight.
    let whole = format!("1\n{}{}", state_line("a", pa, 9), state_line("b", pa, 9));
    std::fs::write(&cut, &whole.as_bytes()[..whole.len() - 120]).unwrap();
    let missing = file_of("missing");
    for file in [garbage, huge, missing, dir, cut] {
        let (port, admin) = (free_port(), free_port());
        let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
        let config = write_config("broken", &config_text(port, admin, &top, &[("a", pa, 1)], "health: off"));
        let running = start(&config);
        assert_eq!(who(port), names(&["a"]), "{}", file.display());
        let state = api(admin, TOKEN, "show servers state app");
        assert_eq!(row(&state, "a")[7], "1", "{}: the configuration's weight: {state}", file.display());
        drop(running);
    }
}

/// A file that HAProxy wrote (`show servers state`, version 1) is read as it is. Its weight and
/// its maintenance are the ones of the file, and it is kept with `save: false`, which only reads.
#[test]
fn a_file_written_by_haproxy_is_read_and_not_written_back() {
    let pa = says("a");
    let (port, admin) = (free_port(), free_port());
    let file = file_of("haproxy");
    let haproxy = format!("1\n# be_id be_name srv_id srv_name srv_addr srv_op_state srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id srv_f_forced_id srv_fqdn srv_port srvrecord srv_use_ssl srv_check_port srv_check_addr srv_agent_addr srv_agent_port\n\
         3 app 1 a 127.0.0.1 2 1 42 1 120 6 4 0 3 0 0 0 - {pa} - 0 0 - - 0\n");
    std::fs::write(&file, &haproxy).unwrap();
    let top = format!("server_state: {{file: \"{}\", save: false}}\n", file.display());
    let config = write_config("haproxy", &config_text(port, admin, &top, &[("a", pa, 1)], "health: off"));
    let running = start(&config);
    let state = api(admin, TOKEN, "show servers state app");
    assert_eq!(row(&state, "a")[6], "1", "forced maintenance from the file: {state}");
    assert_eq!(row(&state, "a")[7], "42", "weight from the file: {state}");
    drop(running);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), haproxy, "save: false never writes");
}

/// Two reloads one directly after the other: the second one carries the state of the first.
#[test]
fn two_reloads_one_after_the_other_keep_the_state() {
    let (pa, pb) = (says("a"), says("b"));
    let file = file_of("twice");
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let site = Site::start("twice", &[("a", pa), ("b", pb)], "health: off", &top);
    assert_eq!(site.api("set server app/a weight 6"), "");
    let master = site.proc().0.id();
    let old = workers(master);
    assert!(Command::new("kill").args(["-HUP", &master.to_string()]).status().unwrap().success());
    assert!(Command::new("kill").args(["-HUP", &master.to_string()]).status().unwrap().success());
    until("both reloads end", || matches!(workers(master).as_slice(), [only] if !old.contains(only)));
    assert_eq!(row(&site.api("show servers state app"), "a")[7], "6");
    assert_eq!(who(site.port), names(&["a", "b"]));
}

/// With `save: true` the process writes the file when it stops: as a regular file with mode 0600,
/// in place of a symlink (whose target is not written), and the next start reads it.
#[test]
fn the_state_is_saved_when_the_process_stops_in_place_of_a_symlink() {
    use std::os::unix::fs::PermissionsExt;
    let (pa, pb) = (says("a"), says("b"));
    let file = file_of("saved");
    let target = file_of("target");
    std::fs::write(&target, "do not touch\n").unwrap();
    std::os::unix::fs::symlink(&target, &file).unwrap();
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let mut site = Site::start("saved", &[("a", pa), ("b", pb)], "health: off", &top);
    assert_eq!(site.api("set server app/a weight 4"), "");
    site.stop();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "do not touch\n", "the target of the link is not written");
    let meta = std::fs::symlink_metadata(&file).unwrap();
    assert!(meta.file_type().is_file(), "the link is replaced by a file");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.lines().any(|l| l.contains(" a ") && l.split(' ').nth(7) == Some("4")), "{text}");

    let restarted = Site::start("saved-again", &[("a", pa), ("b", pb)], "health: off", &top);
    assert_eq!(row(&restarted.api("show servers state app"), "a")[7], "4");
}

/// A server that the API added is not in the configuration, so the next process forgets it.
#[test]
fn a_server_added_at_run_time_is_forgotten_by_a_reload() {
    let (pa, pb, pc) = (says("a"), says("b"), says("c"));
    let file = file_of("added");
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let site = Site::start("added", &[("a", pa), ("b", pb)], "health: off", &top);
    assert!(site.api(&format!("add server app/c 127.0.0.1:{pc} weight 1 maxconn 100")).contains("New server"));
    assert_eq!(site.api("enable server app/c"), "");
    assert_eq!(who(site.port), names(&["a", "b", "c"]));
    reload(site.proc());
    assert!(!site.api("show servers state app").contains(" c "), "the added server is gone");
    assert_eq!(who(site.port), names(&["a", "b"]));
}

/// The six states of a server: configured as disabled or not, and ready, draining or in
/// maintenance by the API. Each one is the same after a reload.
#[test]
fn the_admin_state_of_each_disabled_and_enabled_server_survives_a_reload() {
    let (p1, p2, p3, d1, d2, d3) = (says("p1"), says("p2"), says("p3"), says("d1"), says("d2"), says("d3"));
    let (port, admin) = (free_port(), free_port());
    let file = file_of("admin-bits");
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let to = [("p1", p1, false), ("p2", p2, false), ("p3", p3, false), ("d1", d1, true), ("d2", d2, true), ("d3", d3, true)];
    let items: Vec<String> = to
        .iter()
        .map(|(n, p, off)| format!("{{addr: \"127.0.0.1:{p}\", name: {n}{}}}", if *off { ", disabled: true" } else { "" }))
        .collect();
    let text = format!(
        "{}\napi: {{token: {TOKEN}}}\n{top}sites:\n  \"*\":\n    tls: off\n    routes:\n      - name: app\n        path: \"/*\"\n        to: [{}]\n        health: off\n",
        ADDR_LINE.replace("{port}", &port.to_string()).replace("{admin}", &admin.to_string()),
        items.join(", ")
    );
    let config = write_config("admin-bits", &text);
    let running = start(&config);
    assert_eq!(api(admin, TOKEN, "set server app/p2 state drain"), "");
    assert_eq!(api(admin, TOKEN, "set server app/p3 state maint"), "");
    assert_eq!(api(admin, TOKEN, "set server app/d1 state ready"), "");
    assert_eq!(api(admin, TOKEN, "set server app/d3 state drain"), "");
    let before = api(admin, TOKEN, "show servers state app");
    let states = |s: &str| -> Vec<String> { ["p1", "p2", "p3", "d1", "d2", "d3"].iter().map(|n| row(s, n)[6].clone()).collect() };
    let expected = states(&before);
    assert_eq!(expected, ["0", "8", "1", "4", "5", "12"], "{before}");

    reload(&running);

    assert_eq!(states(&api(admin, TOKEN, "show servers state app")), expected);
}

/// A worker that is stopped does not hold a reload: after a second, the new worker starts without
/// it, and the stopped one is ended once it runs again.
#[test]
fn a_worker_that_does_not_answer_does_not_hold_a_reload() {
    let (pa, pb) = (says("a"), says("b"));
    let file = file_of("stuck");
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let site = Site::start("stuck", &[("a", pa), ("b", pb)], "health: off", &top);
    let master = site.proc().0.id();
    // One that has not begun to serve would hold up its own start, not the reload.
    assert_eq!(who(site.port), names(&["a", "b"]), "the first worker serves");
    let old = workers(master)[0];
    assert!(Command::new("kill").args(["-STOP", &old.to_string()]).status().unwrap().success());
    let started = Instant::now();
    assert!(Command::new("kill").args(["-HUP", &master.to_string()]).status().unwrap().success());
    until("the new worker runs next to the stopped one", || workers(master).iter().any(|w| *w != old));
    let took = started.elapsed();
    assert!(took < Duration::from_secs(5), "the reload took {took:?}");
    assert_eq!(who(site.port), names(&["a", "b"]), "the new worker serves");
    assert!(Command::new("kill").args(["-CONT", &old.to_string()]).status().unwrap().success());
    until("the old worker ends", || !workers(master).contains(&old));
}

/// A worker that crashes says nothing any more: the next one goes on with what the master has asked
/// for on the way. Most of all, a server that is back at work is not sent to the maintenance that an
/// old file has it in.
#[test]
fn a_worker_that_crashes_leaves_its_state_to_the_next_one() {
    let (pa, pb) = (says("a"), says("b"));
    let file = file_of("crash");
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let site = Site::start("crash", &[("a", pa), ("b", pb)], "health: off", &top);
    let master = site.proc().0.id();
    until("the worker runs", || !workers(master).is_empty());
    let saved = || std::fs::read_to_string(&file).unwrap_or_default();
    let crash = || {
        let old = workers(master);
        assert!(Command::new("kill").args(["-KILL", &old[0].to_string()]).status().unwrap().success());
        until("the next worker answers", || {
            matches!(workers(master).as_slice(), [only] if !old.contains(only)) && std::net::TcpStream::connect(("127.0.0.1", site.admin)).is_ok()
        });
    };
    let maint = |text: &str| row(text, "a")[6] == "1";

    assert_eq!(site.api("set server app/a state maint"), "");
    until("the maintenance is in the file", || !saved().is_empty() && maint(&saved()));
    crash();
    assert!(maint(&site.api("show servers state app")));

    assert_eq!(site.api("set server app/a state ready"), "");
    until("its end is in the file", || !maint(&saved()));
    let written = || std::fs::metadata(&file).unwrap().modified().unwrap();
    let last = written();
    crash();
    assert!(!maint(&site.api("show servers state app")));
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(written(), last, "nothing has changed: nothing is written");
}

/// The state of a reload is written before the new worker reads it, and the time that takes is
/// the time of the new worker's start: far less than a second for a small file.
#[test]
fn a_reload_with_a_state_file_is_quick() {
    let (pa, pb) = (says("a"), says("b"));
    let file = file_of("quick");
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let site = Site::start("quick", &[("a", pa), ("b", pb)], "health: off", &top);
    assert_eq!(site.api("set server app/a weight 5"), "");
    let master = site.proc().0.id();
    let old = workers(master);
    let started = Instant::now();
    assert!(Command::new("kill").args(["-HUP", &master.to_string()]).status().unwrap().success());
    until("the reload ends", || matches!(workers(master).as_slice(), [only] if !old.contains(only)));
    let took = started.elapsed();
    eprintln!("reload took {took:?}");
    assert!(took < Duration::from_secs(2), "the reload took {took:?}");
    assert_eq!(row(&site.api("show servers state app"), "a")[7], "5");
}

/// A state file that cannot be written in its directory refuses the start, with the reason.
#[test]
fn a_state_file_that_cannot_be_written_refuses_the_start() {
    if id_u() == "0" {
        eprintln!("root writes anywhere: skipped");
        return;
    }
    let dir = file_of("readonly-dir");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o500)).unwrap();
    let file = dir.join("servers.state");
    let pa = says("a");
    let (port, admin) = (free_port(), free_port());
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let config = write_config("readonly", &config_text(port, admin, &top, &[("a", pa, 1)], "health: off"));
    let mut child = Command::new(BIN).arg("-c").arg(&config).args(["--threads", "2"]).stderr(std::process::Stdio::piped()).spawn().unwrap();
    let by = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() > by {
            let _ = child.kill();
            panic!("the process started with an unwritable state directory");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut said = String::new();
    let _ = std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut said);
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    assert!(!status.success());
    assert!(said.contains("not writable"), "{said}");
}

/// The name of the user that runs the test: `0` is root.
fn id_u() -> String {
    let out = Command::new("id").arg("-u").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// As root, the worker drops to `run.user` and the master, which keeps the rights, writes the
/// file: the state is kept across the reload.
#[test]
fn as_root_the_worker_drops_its_user_and_the_state_is_still_kept() {
    if id_u() != "0" {
        eprintln!("not root: skipped");
        return;
    }
    let (pa, pb) = (says("a"), says("b"));
    let file = file_of("dropped");
    let top = format!("run: {{user: nobody}}\nserver_state: {{file: \"{}\"}}\n", file.display());
    let site = Site::start("dropped", &[("a", pa), ("b", pb)], "health: off", &top);
    assert_eq!(site.api("set server app/a weight 8"), "");
    reload(site.proc());
    assert_eq!(row(&site.api("show servers state app"), "a")[7], "8");
}

/// A temporary file that a crash left under the name the pid gave in the past (a symlink to a file
/// that must not change) does not stop the save: the new names carry a part that is not the pid.
#[test]
fn a_stale_temporary_file_does_not_stop_the_save() {
    let (pa, pb) = (says("a"), says("b"));
    let file = file_of("stale");
    let target = file_of("stale-target");
    std::fs::write(&target, "do not touch\n").unwrap();
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let mut site = Site::start("stale", &[("a", pa), ("b", pb)], "health: off", &top);
    assert_eq!(site.api("set server app/a weight 9"), "");
    let master = site.proc().0.id();
    let stale = file.parent().unwrap().join(format!(".{}.{}.tmp", file.file_name().unwrap().to_string_lossy(), master));
    std::os::unix::fs::symlink(&target, &stale).unwrap();
    site.stop();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "do not touch\n");
    let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("no state written: {e}"));
    assert!(text.lines().any(|l| l.contains(" a ") && l.split(' ').nth(7) == Some("9")), "{text}");
    let _ = std::fs::remove_file(&stale);
}

/// A server given by a name that has no address yet takes the address of the file, with the port of
/// the configuration: the port in the file is not used for it.
#[test]
fn a_named_server_without_an_address_takes_the_file_address_with_the_configured_port() {
    let pa = says("a");
    let (port, admin) = (free_port(), free_port());
    let file = file_of("named");
    let haproxy = "1\n# be_id be_name srv_id srv_name srv_addr srv_op_state srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id srv_f_forced_id srv_fqdn srv_port srvrecord srv_use_ssl srv_check_port srv_check_addr srv_agent_addr srv_agent_port\n\
         3 app 1 a 127.0.0.1 2 0 1 1 1 0 0 0 0 0 0 0 - 9999 - 0 0 - - 0\n";
    std::fs::write(&file, haproxy).unwrap();
    let top = format!("server_state: {{file: \"{}\", save: false}}\n", file.display());
    let text = config_text(port, admin, &top, &[("a", pa, 1)], "health: off")
        .replace(&format!("127.0.0.1:{pa}"), &format!("nobody-here.invalid:{pa}"));
    let config = write_config("named", &text);
    let _running = start(&config);
    let state = api(admin, TOKEN, "show servers state app");
    let r = row(&state, "a");
    assert_eq!(r[4], "127.0.0.1", "the address of the file: {state}");
    assert_eq!(r[18], pa.to_string(), "the port of the configuration, not the file's 9999: {state}");
}

/// The time since the last change of a server's state survives a reload: a process that has just
/// started still reports the age the file gave.
#[test]
fn the_time_since_the_last_change_survives_a_reload() {
    let (pa, pb) = (says("a"), says("b"));
    let file = file_of("age");
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let site = Site::start("age", &[("a", pa), ("b", pb)], "health: off", &top);
    let master = site.proc().0.id();
    until("the first worker runs", || !workers(master).is_empty());
    std::thread::sleep(Duration::from_millis(2100));
    reload(site.proc());
    let secs: u64 = row(&site.api("show servers state app"), "a")[9].parse().unwrap();
    assert!(secs >= 2, "the age was lost: {secs}s");
}

/// A run-time address (`set server addr`) survives a reload while the configuration still has the
/// address it had when the move was saved; a configuration that names another address wins.
#[test]
fn a_moved_address_survives_a_reload_only_while_the_configuration_keeps_its_address() {
    let (pa, moved, other) = (says("a"), says("moved"), says("other"));
    let (port, admin) = (free_port(), free_port());
    let file = file_of("moved");
    let top = format!("server_state: {{file: \"{}\"}}\n", file.display());
    let config = write_config("moved", &config_text(port, admin, &top, &[("a", pa, 1)], "health: off"));
    let running = start(&config);
    assert!(api(admin, TOKEN, &format!("set server app/a addr 127.0.0.1 port {moved}")).contains("port changed"));

    reload(&running);
    assert_eq!(kept(&api(admin, TOKEN, "show servers state app"), "a").3, moved.to_string(), "the moved port survives");
    assert_eq!(who(port), names(&["moved"]));

    std::fs::write(&config, config_text(port, admin, &top, &[("a", other, 1)], "health: off")).unwrap();
    reload(&running);
    assert_eq!(kept(&api(admin, TOKEN, "show servers state app"), "a").3, other.to_string(), "the configuration names another address now");
    assert_eq!(who(port), names(&["other"]));
}

/// What an agent has said last holds in the new process until the agent answers there: the checks of the
/// server do not know why it is down.
#[test]
fn a_server_that_its_agent_has_taken_down_stays_down_after_a_reload() {
    let (a, b) = (says("a"), says("b"));
    let agent = TcpListener::bind("127.0.0.1:0").unwrap();
    let agent_port = agent.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    std::thread::spawn(move || {
        // It answers once. The second time it takes its time.
        let mut open = Vec::new();
        for mut s in agent.incoming().flatten() {
            if count.fetch_add(1, SeqCst) == 0 {
                let _ = s.write_all(b"down\n");
            }
            open.push(s);
        }
    });
    let (port, admin, state) = (free_port(), free_port(), file_of("agent-down"));
    let config = format!(
        "{}\napi: {{token: {TOKEN}}}\nserver_state: {{file: \"{}\"}}\nsites:\n  \"*\":\n    tls: off\n    routes:\n      - name: app\n        \
         path: \"/*\"\n        health: {{path: /check, every: 20ms}}\n        to:\n          \
         - {{addr: \"127.0.0.1:{a}\", name: a, check: {{agent: {{port: {agent_port}, inter: 1s}}}}}}\n          \
         - {{addr: \"127.0.0.1:{b}\", name: b}}\n",
        ADDR_LINE.replace("{port}", &port.to_string()).replace("{admin}", &admin.to_string()),
        state.display()
    );
    let p = start(&write_config("agent-down", &config));
    until("the agent takes it down", || who(port) == names(&["b"]));
    reload(&p);
    let before = asked.load(SeqCst);
    until("the new process asks", || asked.load(SeqCst) > before);
    assert_eq!(who(port), names(&["b"]));
    let line = std::fs::read_to_string(&state).unwrap();
    assert!(line.contains("# agent-down app a\n"), "{line}");
}

/// A TCP listener with a file of its own, under its name here, and as HAProxy has written it, where the
/// backend had another name.
#[test]
fn the_own_file_of_a_tcp_listener_is_read() {
    let line = |backend: &str, server: &str, weight| state_line(server, 9, weight).replace(" app ", &format!(" {backend} "));
    let head = "1\n# be_id be_name srv_id srv_name srv_addr srv_op_state srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id srv_f_forced_id srv_fqdn srv_port srvrecord srv_use_ssl srv_check_port srv_check_addr srv_agent_addr srv_agent_port\n";
    let (port, admin) = (free_port(), free_port());
    let name = format!("tcp:127.0.0.1:{port}");
    let of_two = line("db", "a", 7) + &line("other", "a", 8);
    for (what, text, weight) in [("ours", line(&name, "a", 7) + &line("db", "a", 8), "7"), ("haproxys", line("db", "a", 7), "7"), ("nobody-knows", of_two, "1")] {
        let file = file_of(&format!("tcp-{what}"));
        std::fs::write(&file, format!("{head}{text}")).unwrap();
        let config = write_config(
            &format!("state-tcp-{what}"),
            &format!("listen: {{ admin: \"127.0.0.1:{admin}\" }}\napi: {{token: {TOKEN}}}\ntcp:\n  - listen: \"127.0.0.1:{port}\"\n    to: [{{addr: \"127.0.0.1:9\", name: a}}]\n    health: off\n    server_state: {file:?}\n"),
        );
        let running = start(&config);
        let state = api(admin, TOKEN, &format!("show servers state {name}"));
        assert_eq!(row(&state, "a")[7], weight, "{what}: {state}");
        drop(running);
    }
}
