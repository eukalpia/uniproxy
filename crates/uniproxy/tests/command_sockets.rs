//! `listen.command_sockets`: the commands of HAProxy's stats socket, for the tools that are made for it.

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

use crate::support::master::{Master, PATIENCE, echo, kill, wait_for};
use crate::support::{BIN, connect, free_port, start, write_config};

/// A name for a socket that nobody has.
fn at(name: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// What `socat` does: sends all it has, ends its side, and reads to the end.
fn socat(socket: &Path, commands: &str) -> std::io::Result<String> {
    let mut s = UnixStream::connect(socket)?;
    s.set_read_timeout(Some(PATIENCE))?;
    s.write_all(commands.as_bytes())?;
    // (An error: the answer is there already, and the other side has closed.)
    let _ = s.shutdown(Shutdown::Write);
    let mut said = String::new();
    s.read_to_string(&mut said)?;
    Ok(said)
}

fn config(name: &str, sockets: &str) -> PathBuf {
    let text = format!(
        "run: {{ hard_stop_after: 20s }}\nlog: {{ access: off }}\nlisten:\n  http: \"127.0.0.1:{}\"\n  https: off\n  command_sockets:\n{sockets}\
         sites:\n  app:\n    to: [{{ addr: \"{}\", name: s1 }}]\n    health: off\n",
        free_port(),
        echo()
    );
    write_config(name, &text)
}

#[test]
fn tools_of_haproxy_find_what_they_know() {
    let (all, few) = (at("cs-all"), at("cs-few"));
    let port = free_port();
    let sockets = format!(
        "    - {{ address: \"unix:{}\", level: admin }}\n    - {{ address: \"unix:{}\", mode: 660, level: user, severity_output: number }}\n    \
         - {{ address: \"127.0.0.1:{port}\", token: 0123456789abcdef01234567 }}\n",
        all.display(),
        few.display()
    );
    let _p = start(&config("cs-tools", &sockets));
    drop(connect(port));
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!([mode(&all), mode(&few)], [0o600, 0o660]);

    let said = socat(&all, "show cli sockets;show servers state;disable server app/s1;show stat\n").unwrap();
    let parts: Vec<&str> = said.split("\n\n").collect();
    assert_eq!(
        parts[0],
        format!("# socket lvl processes\nunix@{} admin all\nunix@{} user all\nipv4@127.0.0.1:{port} operator all", all.display(), few.display())
    );
    assert!(parts[1].starts_with("1\n# be_id be_name "), "{said}");
    // (An empty answer is an empty line.)
    assert!(parts[2].starts_with("\n# pxname,svname,") && parts[2].contains("app,s1,") && parts[2].contains(",MAINT,"), "{said}");
    assert_eq!(socat(&few, "disable server app/s1\n").unwrap(), "[3]: Permission denied\n\n");

    // Each thread writes down ten times a second how it does.
    let threads = || socat(&all, "show threads\n").unwrap();
    wait_for("both threads have counted", PATIENCE, || threads().lines().filter(|l| l.contains(" act=") && !l.contains(" loops=0 ")).count() == 2);
    let said = socat(&all, "show activity;show info\n").unwrap();
    assert!(said.contains("\nloops: ") && said.contains(" [ ") && said.contains("\noverload_level: "), "{said}");
    // What hatop wants to know, or it gives up.
    for name in ["Name", "Version", "Release_date", "Nbproc", "Process_num", "Pid", "Uptime", "Maxconn", "CurrConns", "Maxpipes", "PipesUsed", "Tasks", "Run_queue", "node"] {
        assert!(said.contains(&format!("\n{name}: ")), "{name}: {said}");
    }
    assert!(!said.contains("\nTasks: 0\n") && said.contains("\nWorker_id: "), "{said}");

    let mut s = connect(port);
    s.write_all(b"show info;auth 0123456789abcdef01234567;show cli level\n").unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    assert!(said.ends_with("comes first.\n\n\noperator\n\n"), "{said}");
}

/// Nobody finds the socket missing or without an answer while workers come and go.
#[test]
fn the_socket_is_there_through_reloads_and_a_crash() {
    let socket = at("cs-reload");
    let m = Master::start(&config("cs-reload", &format!("    - {{ address: \"unix:{}\", level: admin }}\n", socket.display())));
    let stop = Arc::new(AtomicBool::new(false));
    let tools: Vec<_> = (0..4)
        .map(|_| {
            let (socket, stop) = (socket.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut asked = 0;
                while !stop.load(Relaxed) {
                    let said = socat(&socket, "show info;show stat\n").unwrap_or_else(|e| panic!("after {asked}: {e}"));
                    assert!(said.contains("\nPid: ") && said.ends_with(",\n\n"), "after {asked}: {said}");
                    asked += 1;
                }
                asked
            })
        })
        .collect();
    // An operator who looks on: the connection ends with its worker, for commands given there would be lost.
    let mut human = UnixStream::connect(&socket).unwrap();
    human.set_read_timeout(Some(PATIENCE)).unwrap();
    human.write_all(b"prompt\n").unwrap();
    human.read_exact(&mut [0; 3]).unwrap();
    for _ in 0..3 {
        m.reload();
    }
    let mut rest = Vec::new();
    human.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    let asked: Vec<u32> = {
        std::thread::sleep(Duration::from_millis(200));
        stop.store(true, Relaxed);
        tools.into_iter().map(|t| t.join().unwrap()).collect()
    };
    assert!(asked.iter().all(|n| *n > 3), "{asked:?}");
    let pid = |said: String| said.lines().find_map(|l| l.strip_prefix("Pid: ")?.parse::<u32>().ok());
    assert_eq!(pid(socat(&socket, "show info\n").unwrap()), Some(m.worker()));
    // Who comes while there is no worker waits for the next one.
    let old = m.worker();
    kill("-KILL", old);
    let said = pid(socat(&socket, "show info\n").unwrap_or_default());
    if said.is_none() {
        wait_for("the next worker", PATIENCE, || m.worker() != old);
        assert_eq!(pid(socat(&socket, "show info\n").unwrap()), Some(m.worker()));
    }
}

#[test]
fn a_session_that_waits_does_not_keep_the_process() {
    let socket = at("cs-stop");
    let mut p = start(&config("cs-stop", &format!("    - \"unix:{}\"\n", socket.display())));
    wait_for("the socket", PATIENCE, || UnixStream::connect(&socket).is_ok());
    let mut idle = UnixStream::connect(&socket).unwrap();
    idle.write_all(b"prompt\n").unwrap();
    idle.read_exact(&mut [0; 3]).unwrap();
    let since = Instant::now();
    Command::new("kill").args(["-TERM", &p.0.id().to_string()]).status().unwrap();
    p.0.wait().unwrap();
    assert!(since.elapsed() < Duration::from_secs(5), "{:?}", since.elapsed());
    assert!(!socket.exists(), "its file goes with it");
}

/// `trace`: nothing is written down until somebody asks for it, and then what happens to each connection.
#[test]
fn a_trace_tells_what_happens_to_a_connection() {
    let (socket, port) = (at("cs-trace"), free_port());
    let server = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let _ = s.read(&mut [0; 4096]);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            }
        });
        addr
    };
    let text = format!(
        "log: {{ access: off }}\nlisten:\n  http: \"127.0.0.1:{port}\"\n  https: off\n  command_sockets: [{{ address: \"unix:{}\", level: operator }}]\n\
         sites:\n  app:\n    to: [{{ addr: \"{server}\", name: s1 }}]\n    health: off\n",
        socket.display()
    );
    let _p = start(&write_config("cs-trace", &text));
    let ask = || {
        let mut s = connect(port);
        s.write_all(b"GET / HTTP/1.1\r\nhost: app\r\nconnection: close\r\n\r\n").unwrap();
        s.read_to_end(&mut Vec::new()).unwrap();
    };
    let say = |commands: &str| socat(&socket, commands).unwrap();
    ask();
    assert_eq!(say("show events buf0\n"), "\n");
    assert!(say("show trace\n").contains(" [.] session    -> none "));
    assert_eq!(say("trace session sink buf0 lock session start sess_new pause sess_end\n"), "\n");
    ask();
    let mut lines = String::new();
    wait_for("the end of the connection is told", PATIENCE, || {
        lines = say("show events buf0\n");
        lines.contains("|sess_end]")
    });
    let events: Vec<&str> = lines.trim_end().lines().map(|l| l.split_once("|1|").unwrap().1).collect();
    let ids: Vec<&str> = events.iter().map(|e| e.split(' ').nth(1).unwrap()).collect();
    let names: Vec<&str> = events.iter().map(|e| e.split(']').next().unwrap()).collect();
    assert_eq!(names, ["sess_new", "sess_request", "sess_server", "sess_end"], "{lines}");
    assert!(ids.iter().all(|id| *id == ids[0]) && events[2].contains(" fe=http srv=s1 requests=1 age="), "{lines}");
    assert!(say("trace 0;show trace session\n").starts_with("All traces now stopped\n\nTrace status for session:\n"));
    ask();
    assert_eq!(say("show events buf0\n"), lines);
    assert_eq!(say("user;trace session start now\n"), "\nPermission denied\n\n");
}

#[test]
fn a_port_for_everybody_is_not_opened() {
    let file = config("cs-open", "    - \"0.0.0.0:9\"\n");
    let out = Command::new(BIN).arg("-c").arg(&file).output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && said.contains("cs-open") && said.contains(":7:7") && said.contains("открыт другим машинам"), "{said}");
}
