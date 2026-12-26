//! `run`: the name of this node in `show info`, who the process runs as, and its limits.

use crate::support::{api, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn show_info_names_the_node_and_describes_it() {
    let (admin, http) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{http}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\n\
         run: {{node: edge-7, description: \"Edge in Rome\"}}\n\
         sites:\n  a.com:\n    to: 127.0.0.1:1\n"
    );
    let _running = start(&write_config("run-identity", &text));
    let info = api(admin, TOKEN, "show info");
    assert!(info.contains("node: edge-7\n"), "{info}");
    assert!(info.contains("description: Edge in Rome\n"), "{info}");
}

#[test]
fn without_them_show_info_has_no_description_line() {
    let (admin, http) = (free_port(), free_port());
    let text = format!(
        "listen: {{http: \"127.0.0.1:{http}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\n\
         sites:\n  a.com:\n    to: 127.0.0.1:1\n"
    );
    let _running = start(&write_config("run-identity-default", &text));
    let info = api(admin, TOKEN, "show info");
    assert!(info.contains("node: "), "{info}");
    assert!(!info.contains("description:"), "{info}");
}

/// A hard limit below the soft one is refused by the system: with `strict_limits` the start fails
/// and says why; without it the proxy starts with the system's limit.
#[test]
fn a_refused_open_files_limit_stops_the_start_only_when_strict() {
    let admin = free_port();
    let base = format!(
        "listen: {{http: \"127.0.0.1:{}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\n\
         sites:\n  a.com:\n    to: 127.0.0.1:1\n",
        free_port()
    );
    let strict = format!("run: {{max_open_files: 2000, open_files_hard: 1000, strict_limits: true}}\n{base}");
    let out = std::process::Command::new(crate::support::BIN)
        .arg("-c")
        .arg(write_config("run-identity-strict", &strict))
        .args(["--threads", "1"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("run.max_open_files"), "{out:?}");

    let lenient = format!("run: {{max_open_files: 2000, open_files_hard: 1000}}\n{base}");
    let _running = start(&write_config("run-identity-lenient", &lenient));
    assert!(api(admin, TOKEN, "show info").contains("node: "));
}

/// `run.user` and `run.group` take a number as well as a name; `--check` looks both up.
#[test]
fn numeric_user_and_group_pass_the_check() {
    let text = "run: {user: \"0\", group: \"0\"}\nsites:\n  a.com:\n    to: 127.0.0.1:1\n";
    let out = std::process::Command::new(crate::support::BIN)
        .arg("-c")
        .arg(write_config("run-identity-numeric", text))
        .arg("--check")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

/// The agent of `spoe` is behind a socket that only root may open. The worker is somebody else by the time
/// that it looks for agents.
#[test]
fn as_root_agents_are_spoken_with_as_the_user_of_the_worker() {
    use std::os::unix::fs::PermissionsExt;
    let id = std::process::Command::new("id").arg("-u").output().unwrap();
    if id.stdout != b"0\n" {
        eprintln!("not root: skipped");
        return;
    }
    let path = std::env::temp_dir().join(format!("uniproxy-agent-{}.sock", std::process::id()));
    let agent = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    agent.set_nonblocking(true).unwrap();
    let http = free_port();
    let text = format!(
        "run: {{ user: nobody }}\nlisten: {{http: \"127.0.0.1:{http}\", https: off}}\n\
         spoe:\n  one:\n    to: \"unix:{}\"\n    health: {{ every: 100ms, timeout: 1s }}\n    messages:\n      m: {{ event: on-client-session }}\n\
         sites:\n  \"*\":\n    tls: off\n    spoe: [one]\n    to: 127.0.0.1:1\n",
        path.display()
    );
    let _running = start(&write_config("run-identity-agent", &text));
    drop(crate::support::connect(http));
    std::thread::sleep(std::time::Duration::from_millis(500));
    let came = agent.accept();
    std::fs::remove_file(&path).unwrap();
    assert!(came.is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock), "root has asked the agent");
}

/// The system lets the process open 512 files, limit and all: it takes as many clients as it can
/// serve with them, and says so. With `strict_limits` it does not start.
#[test]
fn connections_that_have_no_room_under_the_limit_on_open_files_are_not_taken() {
    let (admin, http) = (free_port(), free_port());
    let start_with = |name: &str, run: &str| {
        let text = format!(
            "listen: {{http: \"127.0.0.1:{http}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\n{run}\
             limits: {{max_connections: 5000}}\nsites:\n  a.com:\n    to: 127.0.0.1:1\n"
        );
        let mut shell = std::process::Command::new("sh");
        shell.args(["-c", "ulimit -n 512 && exec \"$0\" \"$@\"", crate::support::BIN, "--threads", "1", "--no-supervisor", "-c"]);
        shell.arg(write_config(name, &text)).stderr(std::process::Stdio::piped());
        shell
    };
    let running = crate::support::Proc(start_with("open-files", "").spawn().unwrap());
    let info = api(admin, TOKEN, "show info");
    drop(running);
    assert!(info.contains("Maxconn: 192\n"), "{info}");

    let out = start_with("open-files-strict", "run: {strict_limits: true}\n").output().unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(said.contains("512 open files are allowed") && said.contains("limits.max_connections: 5000"), "{said}");
}

/// One client may ask for a hundred things at once, each from a server of its own: what the system allows is taken,
/// and not only what the clients themselves need.
#[test]
fn the_process_takes_all_the_open_files_that_the_system_allows() {
    let (admin, http) = (free_port(), free_port());
    let text = |run: &str| {
        format!("listen: {{http: \"127.0.0.1:{http}\", https: off, admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\n{run}limits: {{max_connections: 100}}\nsites:\n  a.com:\n    to: 127.0.0.1:1\n")
    };
    for (run, limit) in [("", 9000), ("run: {open_files_hard: 5000}\n", 5000), ("run: {max_open_files: 4000}\n", 4000)] {
        let mut shell = std::process::Command::new("sh");
        shell.args(["-c", "ulimit -Sn 300 && ulimit -Hn 9000 && exec \"$0\" \"$@\"", crate::support::BIN, "--threads", "1", "--no-supervisor", "-c"]);
        let running = crate::support::Proc(shell.arg(write_config("open-files-all", &text(run))).spawn().unwrap());
        let info = api(admin, TOKEN, "show info");
        drop(running);
        assert!(info.contains(&format!("Ulimit-n: {limit}\n")) && info.contains("Maxconn: 100\n"), "{run}: {info}");
    }
}
