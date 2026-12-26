//! `-S`: the command socket of the master process, for the tools that are made for HAProxy's master CLI.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::support::master::{Master, PATIENCE, echo, is_there, kill, wait_for};
use crate::support::{BIN, connect, free_port, write_config};

/// A name for a socket that nobody has.
fn at(name: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn text(port: u16) -> String {
    format!(
        "run: {{ hard_stop_after: 60s }}\nlog: {{ access: off }}\nlisten:\n  http: \"127.0.0.1:{port}\"\n  https: off\n\
         sites:\n  \"*\":\n    to: [{{ addr: \"{}\", name: s1 }}]\n    health: off\n    http_request: [\"return status 200 content-type text/plain string here if {{ path /here }}\"]\n",
        echo()
    )
}

fn begin(config: &Path, spec: &str) -> Master {
    let m = Master::run(Command::new(BIN).arg("-c").arg(config).args(["--threads", "2", "-S", spec]));
    m.hears("commands for the master ");
    m
}

fn open(socket: &Path) -> UnixStream {
    let s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(PATIENCE * 2)).unwrap();
    s
}

/// What `socat` does: sends all it has, ends its side, and reads to the end.
fn socat(socket: &Path, commands: &str) -> String {
    let mut s = open(socket);
    s.write_all(commands.as_bytes()).unwrap();
    // (An error: the answer is there already, and the other side has closed.)
    let _ = s.shutdown(Shutdown::Write);
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    said
}

fn until(s: &mut UnixStream, end: &str) -> String {
    let mut got = Vec::new();
    while !got.ends_with(end.as_bytes()) {
        let mut b = [0];
        s.read_exact(&mut b).unwrap_or_else(|e| panic!("{e} after {:?}", String::from_utf8_lossy(&got)));
        got.push(b[0]);
    }
    String::from_utf8(got).unwrap()
}

fn serves(port: u16) -> bool {
    let mut s = connect(port);
    s.write_all(b"GET /here HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    said.starts_with("HTTP/1.1 200 ") && said.ends_with("here")
}

/// The pids of the workers, the one that serves first.
fn workers(socket: &Path) -> Vec<u32> {
    socat(socket, "show proc\n").lines().filter(|l| l.contains(" worker ")).map(|l| l.split(' ').next().unwrap().parse().unwrap()).collect()
}

#[test]
fn a_reload_says_what_became_of_it_and_commands_reach_the_worker() {
    let (socket, port) = (at("mc-tools"), free_port());
    let config = write_config("mc-tools", &text(port));
    let m = begin(&config, socket.to_str().unwrap());
    assert_eq!(std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777, 0o600);

    let said = socat(&socket, "show proc\n");
    assert!(said.starts_with("#<PID>          <type>          <reloads>       <uptime>        <version>"), "{said}");
    assert!(said.contains(&format!("\n{:<15} master          0 [failed: 0]   0d00h", m.pid())) && said.ends_with("\n\n"), "{said}");
    let first = m.worker();
    assert_eq!(workers(&socket), [first]);
    let info = socat(&socket, "@1 show info\n");
    assert!(info.contains(&format!("\nPid: {first}\n")) && info.ends_with("\n\n"), "{info}");
    assert!(socat(&socket, &format!("@!{first} show version;@master show version\n")).ends_with("\n\n"));

    // A connection that is busy keeps the old worker, which has only its number then.
    let mut busy = connect(port);
    busy.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\n12345").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let said = socat(&socket, "reload;show proc\n");
    assert!(said.starts_with("Success=1\n--\nuniproxy: reloading "), "{said}");
    assert!(said.contains("uniproxy: reloaded: worker ") && !said.contains("<PID>"), "the last command of a connection: {said}");
    wait_for("the new worker is listed", PATIENCE, || workers(&socket).first() == Some(&m.worker()));
    assert_ne!(m.worker(), first);
    assert_eq!(workers(&socket), [m.worker(), first]);
    let table = socat(&socket, "show proc\n");
    assert!(table.contains("\n# old workers\n") && table.contains(&format!("\n{first:<15} worker          1 ")) && table.contains(" 1 [failed: 0] "), "{table}");

    // What is wrong is said to whoever asked for it, and the worker goes on.
    std::fs::write(&config, "listen: [\n").unwrap();
    let said = socat(&socket, "reload\n");
    assert!(said.starts_with("Success=0\n--\n") && said.contains("reload failed, the running worker keeps serving: "), "{said}");
    assert_eq!(socat(&socket, "show startup-logs\n").trim_end(), said.split_once("--\n").unwrap().1.trim_end());
    // ... also what only the worker finds out.
    std::fs::write(&config, text(port) + "stats_file: /there/is/no/such/directory/file\n").unwrap();
    let said = socat(&socket, "reload\n");
    assert!(said.starts_with("Success=0\n--\n") && said.contains("/there/is/no") && said.contains("did not start"), "{said}");
    assert!(serves(port));
    let mut s = open(&socket);
    s.write_all(b"prompt\n").unwrap();
    assert_eq!(until(&mut s, "> "), "master[ReloadFailed]> ");

    // A hard one does not wait for the connection.
    std::fs::write(&config, text(port)).unwrap();
    assert!(is_there(first));
    assert!(socat(&socket, "hard-reload\n").starts_with("Success=1\n"));
    let second = workers(&socket);
    wait_for("the worker with the open connection stays, as it was not in a hurry", PATIENCE, || workers(&socket) == [m.worker(), first]);
    assert!(second.contains(&first));
    let mut held = connect(port);
    held.write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\n12345").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let old = m.worker();
    assert!(socat(&socket, "hard-reload\n").starts_with("Success=1\n"));
    assert_eq!(socat(&socket, &format!("@!{old} show info\n")), format!("The worker {old} takes no commands\n"));
    wait_for("it does not wait for its client", Duration::from_secs(4), || !workers(&socket).contains(&old));
    // It has ended by itself, with all that belongs to it.
    m.hears("the master does not wait for 1 connection(s); exiting");
}

#[test]
fn a_session_goes_from_the_master_to_the_worker_and_back() {
    let (socket, port) = (at("mc-talk"), free_port());
    let m = begin(&write_config("mc-talk", &text(port)), socket.to_str().unwrap());
    let pid = m.worker();
    let mut s = open(&socket);
    let mut ask = |line: &str, end: &str| {
        s.write_all(line.as_bytes()).unwrap();
        until(&mut s, end)
    };
    assert_eq!(ask("prompt\n", "> "), "master> ");
    assert_eq!(ask("expert-mode on\n", "> "), "master(e)> ");
    assert_eq!(ask("experimental-mode on\n", "> "), "master(xe)> ");
    assert_eq!(ask("@1 experimental-mode\n", "master(xe)> "), "experimental-mode is ON\n\nmaster(xe)> ");
    assert_eq!(ask("experimental-mode off\n", "> "), "master(e)> ");
    assert_eq!(ask("@1\n", "> "), format!("{pid}(e)> "));
    assert_eq!(ask("expert-mode\n", "> "), format!("expert-mode is ON\n\n{pid}(e)> "));
    assert_eq!(ask("expert-mode off;@master show cli level\n", "\n\n"), format!("{pid}> admin\n\n"));
    assert_eq!(ask("@\n", "master> "), format!("{pid}> master> "));
    let said = ask("show info\n", "master> ");
    assert!(said.starts_with("Unknown command: 'show'. For a worker: '@1 show info'."), "{said}");
    // The rest of a line is not executed when its beginning has found nobody.
    assert_eq!(ask("@7 show info;show version\n", "> "), "Can't find the target PID matching the prefix '@7'\nmaster> ");
    // A payload goes along.
    assert_eq!(ask("@1 echo a\\;b;@1 set ssl cert no.pem <<end\n", "+ "), "+ ");
    let said = ask("k v\n\nl w\nend\n", "\n\nmaster> ") + &ask("", "\n\nmaster> ");
    assert!(said.starts_with("a;b\n\nmaster> ") && !said.contains("Unknown command") && !said.contains("l w"), "{said}");
    // The worker itself, both ways, until it ends the connection.
    assert_eq!(ask("@@1\n", "\n> "), "\n> ");
    assert_eq!(ask("show cli level\n", "\n> "), "admin\n\n> ");
    assert_eq!(ask("quit\n", "> "), "master> ");
    assert!(ask("@@1 show cli level;show version\n", "master> ").starts_with("admin\n\n"));
    assert_eq!(ask("prompt timed\n", "> ").split(' ').nth(1), Some("master>"));
}

/// The rights of the socket hold for the workers too, whose connections could do anything.
#[test]
fn who_may_little_with_the_master_may_little_with_the_worker() {
    let port = free_port();
    let config = write_config("mc-level", &text(port));
    let door = free_port();
    let m = begin(&config, &format!("127.0.0.1:{door},level,operator"));
    let ask = |commands: &str| {
        let mut s: TcpStream = connect(door);
        s.write_all(commands.as_bytes()).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut said = String::new();
        s.read_to_string(&mut said).unwrap();
        said
    };
    assert_eq!(ask("show cli sockets\n"), format!("# socket lvl processes\nipv4@127.0.0.1:{door} operator all\n\n"));
    assert_eq!(ask("@1 show cli level;@@1 show cli level;show env HOME\n").matches("operator\n").count(), 2);
    assert_eq!(ask("@1 disable server */s1\n"), "Permission denied\n\n");
    assert_eq!(ask("expert-mode on\n"), "Permission denied\n");
    let before = m.worker();
    assert_eq!(ask("user;reload\n"), "Permission denied\n\n");
    assert_eq!(ask("user;hard-reload\n"), "Permission denied\n\n");
    assert_eq!(ask("user;show proc;operator;show cli level\n"), "Permission denied\n\nPermission denied\n");
    // Neither another spelling nor the interactive way lifts it.
    assert_eq!(ask("user;@1 admin;@1 operator;@1 show cli level\n").matches("user\n").count(), 1);
    assert!(ask("user\n@@1\nshow cli level\nquit\n").contains("user\n"));
    assert_eq!(ask("set severity-output number;@1 disable server */s1;show proc x\n"), "[3]: Permission denied\n\n[3]: 'show proc' only supports 'debug' as argument\n\n");
    assert_eq!(m.worker(), before);
}

/// Whatever clients do there, the master reloads, and replaces a worker that dies.
#[test]
fn clients_of_the_socket_do_not_hold_up_the_master() {
    let (socket, port) = (at("mc-bad"), free_port());
    let mut m = begin(&write_config("mc-bad", &text(port)), &format!("{},mode,600", socket.display()));
    // Some say nothing, some do not read, some send no end of a line, and some what is no text.
    let mut bad: Vec<UnixStream> = (0..60).map(|_| UnixStream::connect(&socket).unwrap()).collect();
    for (i, s) in bad.iter_mut().enumerate() {
        s.set_nonblocking(true).unwrap();
        let what: Vec<u8> = match i % 4 {
            0 => Vec::new(),
            1 => "help;@1 show stat;show proc\n".repeat(4000).into_bytes(),
            2 => vec![b'x'; 300 * 1024],
            _ => [b"\xff\xfe\n@1 set ssl cert x <<\n".to_vec(), vec![b'y'; 200 * 1024]].concat(),
        };
        let _ = s.write(&what);
    }
    for _ in 0..2 {
        let since = Instant::now();
        m.reload();
        m.crash();
        assert!(since.elapsed() < PATIENCE, "{:?}", since.elapsed());
        assert!(serves(port));
    }
    drop(bad);
    // Their places are free again.
    wait_for("somebody honest is answered", PATIENCE, || workers(&socket) == [m.worker()]);
    // Nobody waits for the end of the process.
    let _silent: Vec<UnixStream> = (0..20).map(|_| UnixStream::connect(&socket).unwrap()).collect();
    let since = Instant::now();
    assert!(m.stop().success() && since.elapsed() < PATIENCE);
    assert!(!socket.exists(), "the file goes with the master");
}

/// A worker that does nothing any more has an answer missing, and nothing else.
#[test]
fn a_worker_that_is_stuck_does_not_hold_up_the_master() {
    let (socket, port) = (at("mc-stuck"), free_port());
    let m = begin(&write_config("mc-stuck", &text(port)), socket.to_str().unwrap());
    let stuck = m.worker();
    kill("-STOP", stuck);
    let asking = {
        let socket = socket.clone();
        std::thread::spawn(move || socat(&socket, "@1 show info;show version\n"))
    };
    let said = socat(&socket, "hard-reload\n");
    assert!(said.starts_with("Success=1\n"), "{said}");
    assert!(serves(port));
    assert_eq!(asking.join().unwrap(), format!("The worker {stuck} takes no commands\n"));
    wait_for("one that is in a hurry and does not go is killed", PATIENCE, || workers(&socket) == [m.worker()]);
}

/// Tools ask while the configuration is read again and again.
#[test]
fn many_tools_ask_at_once() {
    let (socket, port) = (at("mc-many"), free_port());
    let m = begin(&write_config("mc-many", &text(port)), socket.to_str().unwrap());
    let tools: Vec<_> = (0..40)
        .map(|i| {
            let socket = socket.clone();
            std::thread::spawn(move || {
                for _ in 0..5 {
                    let said = socat(&socket, if i % 10 == 0 { "reload\n" } else { "show proc;@master show version\n" });
                    assert!(said.starts_with("Success=1\n") || said.contains("# workers\n"), "{said}");
                }
            })
        })
        .collect();
    tools.into_iter().for_each(|t| t.join().unwrap());
    assert!(m.times("reloaded: worker ") >= 5);
    assert!(serves(port));
}

#[test]
fn a_socket_that_cannot_be_is_refused_at_the_start() {
    let config = write_config("mc-refused", &text(free_port()));
    let run = |args: &[&str]| {
        let out = Command::new(BIN).arg("-c").arg(&config).args(args).output().unwrap();
        assert!(!out.status.success());
        String::from_utf8(out.stderr).unwrap()
    };
    assert!(run(&["-S", "0.0.0.0:9999"]).contains("asks for no password"));
    assert!(run(&["-S", "/there/is/no/such/dir/m.sock"]).contains("there is no such directory"));
    assert!(run(&["-S", "/tmp/m.sock", "--no-supervisor"]).contains("without --no-supervisor"));
}
