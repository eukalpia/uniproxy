//! A haproxy.cfg with `listen stats`, imported and started: its page shows the TCP listeners too, and
//! an admin changes a server with it.

use crate::support;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use support::{BIN, Proc, connect, free_port, write_config};

/// The status and the whole answer. `admin:AdMiN123` when `login`.
fn ask(port: u16, line: &str, login: bool, fields: &str, body: &str) -> (u16, String) {
    let auth = if login { "Authorization: Basic YWRtaW46QWRNaU4xMjM=\r\n" } else { "" };
    let mut s = connect(port);
    s.write_all(format!("{line} HTTP/1.1\r\nHost: lb.test\r\nConnection: close\r\n{auth}{fields}\r\n{body}").as_bytes()).unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    (said[9..12].parse().unwrap(), said)
}

fn token_of(page: &str) -> String {
    page.split_once("name=\"token\" value=\"").unwrap().1.split_once('"').unwrap().0.to_owned()
}

fn haproxy(socket: &Path, page: u16, db: u16, [one, two]: [u16; 2]) -> String {
    format!(
        "global\n\
        \x20   stats socket {} mode 600 level admin\n\
        \x20   node lb-1\n\
        listen stats\n\
        \x20   bind 127.0.0.1:{page}\n\
        \x20   mode http\n\
        \x20   stats enable\n\
        \x20   stats uri /\n\
        \x20   stats refresh 10s\n\
        \x20   stats show-node\n\
        \x20   stats auth admin:AdMiN123\n\
        \x20   stats admin if TRUE\n\
        listen db\n\
        \x20   bind 127.0.0.1:{db}\n\
        \x20   mode tcp\n\
        \x20   server d1 127.0.0.1:{one}\n\
        \x20   server d2 127.0.0.1:{two}\n",
        socket.display()
    )
}

#[test]
fn an_imported_listen_stats_is_a_page_that_works() {
    let (page, db, to) = (free_port(), free_port(), [free_port(), free_port()]);
    let socket = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("stats-page-{}.sock", std::process::id()));
    let converted = uniproxy_import::convert(&haproxy(&socket, page, db, to), "haproxy.cfg", None);
    let yaml = converted.yaml.unwrap_or_else(|| panic!("does not convert: {:?}", converted.diagnostics));
    let config = write_config("stats-page", &yaml);
    let mut child = Command::new(BIN).arg("-c").arg(&config).args(["--threads", "2"]).stderr(Stdio::piped()).spawn().unwrap();
    let (lines, log) = mpsc::channel();
    let stderr = BufReader::new(child.stderr.take().unwrap());
    std::thread::spawn(move || stderr.lines().map_while(Result::ok).for_each(|l| _ = lines.send(l)));
    let master = child.id();
    let _running = Proc(child);

    let (status, said) = ask(page, "GET /", false, "", "");
    assert!(status == 401 && said.contains("Basic realm=\"HAProxy Statistics\"") && !said.contains("d1"), "{said}");
    let (status, said) = ask(page, "GET /", true, "", "");
    let listener = format!("tcp:127.0.0.1:{db}");
    for part in [" on lb-1</title>", "node lb-1 ", "master-id ", "worker-id ", "refresh: 10", &listener, "value=\"d1\"", "value=\"d2\""] {
        assert!(status == 200 && said.contains(part), "no {part} in {said}");
    }
    let (_, csv) = ask(page, "GET /;csv", true, "", "");
    assert!(csv.contains(&format!("\n{listener},d1,")) && csv.contains("\nhttp,FRONTEND,"), "{csv}");

    let token = token_of(&said);
    let act = |token: &str| {
        let body = format!("s=d2&action=maint&b=tcp%3A127.0.0.1%3A{db}&token={token}");
        let fields = format!("Origin: http://lb.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n", body.len());
        ask(page, "POST /", true, &fields, &body)
    };
    let state = || {
        let (_, csv) = ask(page, "GET /;csv", true, "", "");
        let row = csv.lines().find(|l| l.contains(",d2,")).unwrap_or_else(|| panic!("{csv}")).to_owned();
        row.split(',').nth(17).unwrap().to_owned()
    };
    let (status, said) = act("0123");
    assert!(status == 303 && said.contains("location: /;st=DENY") && state() == "no check", "{said}");
    let (status, said) = act(&token);
    assert!(status == 303 && said.contains("location: /;st=DONE") && state() == "MAINT", "{said}");

    // The scripts for its stats socket go on as well.
    let mut s = UnixStream::connect(&socket).unwrap();
    s.write_all(format!("set server {listener}/d2 state ready;show stat {listener} 4 2\n").as_bytes()).unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    assert!(said.starts_with("\n# pxname,") && said.contains(&format!("\n{listener},d2,")) && said.contains(",no check,"), "{said}");

    let until = Instant::now() + Duration::from_secs(5);
    let mut seen = Vec::new();
    let told = loop {
        match log.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(line) if line.contains("statistics page:") => break line,
            Ok(line) => seen.push(line),
            Err(_) => panic!("no line in {seen:#?}"),
        }
    };
    assert!(told.contains("user admin at 127.0.0.1:") && told.contains(&format!("maint for d2 in {listener}")), "{told}");

    // The next process has other tokens.
    assert!(Command::new("kill").args(["-HUP", &master.to_string()]).status().unwrap().success());
    let until = Instant::now() + Duration::from_secs(15);
    while token_of(&ask(page, "GET /", true, "", "").1) == token {
        assert!(Instant::now() < until, "no new process");
        std::thread::sleep(Duration::from_millis(50));
    }
    let (status, said) = act(&token);
    assert!(status == 303 && said.contains("location: /;st=DENY"), "{said}");
}

#[test]
fn a_page_for_everybody_is_told_of_at_the_check() {
    let site = |page: &str| format!("listen: {{ http: \"127.0.0.1:1\" }}\nsites:\n  \"*\":\n    tls: off\n    routes:\n      - stats: {{ uri: /s{page} }}\n");
    let check = |name: &str, yaml: &str| {
        let done = Command::new(BIN).arg("--check").arg("-c").arg(write_config(name, yaml)).output().unwrap();
        (done.status.success(), String::from_utf8_lossy(&done.stderr).into_owned() + &String::from_utf8_lossy(&done.stdout))
    };
    let (good, said) = check("stats-open", &site(", public: true"));
    assert!(good && said.contains("открыта всем"), "{said}");
    let (good, said) = check("stats-closed", &site(""));
    assert!(!good && said.contains("ни входа, ни условия по адресу"), "{said}");
}
