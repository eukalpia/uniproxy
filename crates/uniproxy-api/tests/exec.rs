//! Executor tests against a mock `Backend` that keeps real server state. Control commands must
//! show up in `show stat` and `show servers state`, permission levels are enforced, and the
//! error texts match HAProxy's.

use std::collections::BTreeMap;
use std::time::Duration;

use uniproxy_api::{
    AdminState, Backend, CliSocket, Command, CounterScope, FrontendControl, HealthState, Info,
    Level, ProxyKind, Response, ServerCmd, ServerControl, ServerRef, ServerState, SessOf,
    SessQuery, Session, SessionRow, SessionRows, StatRow, Weight, execute, parse_line,
};

// --- mock backend ----------------------------------------------------------------------------

#[derive(Clone)]
struct MockServer {
    name: String,
    addr: String,
    port: u16,
    admin: AdminState,
    uweight: u32,
    iweight: u32,
    maxconn: u32,
    health: HealthState,
    health_check: bool,
    agent_check: bool,
}

struct MockBackend {
    name: String,
    servers: Vec<MockServer>,
}

struct MockFrontend {
    name: String,
    enabled: bool,
    maxconn: u32,
}

struct Mock {
    backends: Vec<MockBackend>,
    frontends: Vec<MockFrontend>,
    global_maxconn: u32,
    sessions: Vec<SessionRow>,
    sessions_not_given: usize,
    process: BTreeMap<String, String>,
}

fn mock_server(name: &str, addr: &str, port: u16) -> MockServer {
    MockServer {
        name: name.into(),
        addr: addr.into(),
        port,
        admin: AdminState::Ready,
        uweight: 1,
        iweight: 1,
        maxconn: 0,
        health: HealthState::Up,
        health_check: true,
        agent_check: false,
    }
}

impl Mock {
    fn new() -> Self {
        Mock {
            backends: vec![MockBackend {
                name: "be1".into(),
                servers: vec![
                    mock_server("srv1", "10.0.0.1", 80),
                    mock_server("srv2", "10.0.0.2", 80),
                ],
            }],
            frontends: vec![MockFrontend {
                name: "fe1".into(),
                enabled: true,
                maxconn: 2000,
            }],
            global_maxconn: 4000,
            sessions: Vec::new(),
            process: BTreeMap::new(),
            sessions_not_given: 0,
        }
    }

    fn backend_mut(&mut self, name: &str) -> Option<&mut MockBackend> {
        self.backends.iter_mut().find(|b| b.name == name)
    }
}

fn status_of(s: &MockServer) -> &'static str {
    match (s.admin, s.health) {
        (AdminState::Maint, _) => "MAINT",
        (AdminState::Drain, _) => "DRAIN",
        (AdminState::Ready, HealthState::Down) => "DOWN",
        (AdminState::Ready, HealthState::Stopping) => "UP/STOPPING",
        (AdminState::Ready, HealthState::Up) => "UP",
    }
}

impl ServerControl for MockServer {
    fn set_admin_state(&mut self, state: AdminState) -> Result<(), String> {
        self.admin = state;
        Ok(())
    }
    fn set_weight(&mut self, w: Weight) -> Result<(), String> {
        self.uweight = match w {
            Weight::Absolute(v) => v,
            Weight::Percent(p) => self.iweight * p / 100,
        };
        Ok(())
    }
    fn weights(&self) -> (u32, u32) {
        (self.uweight, self.iweight)
    }
    fn set_addr(&mut self, addr: &str, port: Option<u16>) -> Result<String, String> {
        self.addr = addr.into();
        if let Some(p) = port {
            self.port = p;
        }
        Ok(format!("IP changed to '{addr}' by 'stats socket command'"))
    }
    fn set_health(&mut self, state: HealthState) -> Result<(), String> {
        self.health = state;
        Ok(())
    }
    fn set_agent(&mut self, _up: bool) -> Result<(), String> {
        Ok(())
    }
    fn set_check_place(&mut self, addr: Option<std::net::IpAddr>, port: Option<u16>) -> Result<(), String> {
        Err(format!("check {addr:?} {port:?}"))
    }
    fn set_agent_place(&mut self, addr: Option<std::net::IpAddr>, port: Option<u16>) -> Result<(), String> {
        Err(format!("agent {addr:?} {port:?}"))
    }
    fn set_agent_send(&mut self, text: &str) -> Result<(), String> {
        Err(format!("send {text:?}"))
    }
    fn set_health_check(&mut self, enabled: bool) -> Result<(), String> {
        self.health_check = enabled;
        Ok(())
    }
    fn set_agent_check(&mut self, enabled: bool) -> Result<(), String> {
        self.agent_check = enabled;
        Ok(())
    }
    fn set_maxconn(&mut self, value: u32) -> Result<(), String> {
        self.maxconn = value;
        Ok(())
    }
    fn shutdown_sessions(&mut self) -> Result<(), String> {
        Ok(())
    }
}

impl FrontendControl for MockFrontend {
    fn set_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.enabled = enabled;
        Ok(())
    }
    fn set_maxconn(&mut self, value: u32) -> Result<(), String> {
        self.maxconn = value;
        Ok(())
    }
    fn shutdown(&mut self) -> Result<(), String> {
        Ok(())
    }
}

impl Backend for Mock {
    fn anon_names(&self) -> Vec<String> {
        vec!["be1".into(), "srv1".into(), "srv2".into(), "10.0.0.1".into()]
    }

    fn process_var(&self, name: &str) -> Option<(&'static str, String)> {
        self.process.get(name).map(|v| ("str", v.clone()))
    }

    fn set_process_var(&mut self, name: &str, text: &str) -> Result<(), String> {
        self.process.insert(name.to_string(), text.to_string());
        Ok(())
    }

    fn sessions(&self, query: &SessQuery, limit: usize) -> Result<SessionRows, String> {
        if query.of == Some(SessOf::Backend("nowhere".into())) {
            return Err("No such backend.".into());
        }
        let found: Vec<_> = self.sessions.iter().filter(|s| query.id.is_none_or(|id| id == s.id)).cloned().collect();
        Ok(SessionRows { count: found.len() + self.sessions_not_given, rows: found.into_iter().take(limit).collect() })
    }

    fn shutdown_session(&mut self, id: u64) -> Result<(), String> {
        let at = self.sessions.iter().position(|s| s.id == id).ok_or("No such session (use 'show sess').")?;
        self.sessions.remove(at);
        Ok(())
    }

    fn info(&self) -> Info {
        let mut info = Info::default();
        info.set("Version", "3.0-test");
        info.set("Name", "UniProxy");
        info.set("Nbproc", "1");
        info.set("Maxconn", self.global_maxconn.to_string());
        info
    }

    fn stats(&self) -> Vec<StatRow> {
        let mut rows = Vec::new();
        for (bi, be) in self.backends.iter().enumerate() {
            let mut brow = StatRow::new(ProxyKind::Backend);
            brow.set("pxname", be.name.as_str());
            brow.set("svname", "BACKEND");
            brow.set("iid", (bi + 2).to_string());
            brow.set("sid", "0");
            brow.set("status", "UP");
            rows.push(brow);
            for (si, s) in be.servers.iter().enumerate() {
                let mut row = StatRow::new(ProxyKind::Server);
                row.set("pxname", be.name.as_str());
                row.set("svname", s.name.as_str());
                row.set("iid", (bi + 2).to_string());
                row.set("sid", (si + 1).to_string());
                row.set("weight", s.uweight.to_string());
                row.set("slim", s.maxconn.to_string());
                row.set("status", status_of(s));
                rows.push(row);
            }
        }
        for (fi, fe) in self.frontends.iter().enumerate() {
            let mut row = StatRow::new(ProxyKind::Frontend);
            row.set("pxname", fe.name.as_str());
            row.set("svname", "FRONTEND");
            row.set("iid", (fi + 1).to_string());
            row.set("sid", "0");
            row.set("slim", fe.maxconn.to_string());
            row.set("status", if fe.enabled { "OPEN" } else { "STOP" });
            rows.push(row);
        }
        rows
    }

    fn servers(&self) -> Vec<ServerState> {
        let mut out = Vec::new();
        for (bi, be) in self.backends.iter().enumerate() {
            for (si, s) in be.servers.iter().enumerate() {
                out.push(ServerState {
                    be_id: (bi + 2) as u32,
                    be_name: be.name.clone(),
                    srv_id: (si + 1) as u32,
                    srv_name: s.name.clone(),
                    srv_addr: s.addr.clone(),
                    srv_op_state: 2,
                    srv_admin_state: match s.admin {
                        AdminState::Maint => 0x01,
                        AdminState::Drain => 0x08,
                        AdminState::Ready => 0,
                    },
                    srv_uweight: s.uweight,
                    srv_iweight: s.iweight,
                    srv_check_state: u32::from(s.health_check) * 0x04,
                    srv_port: s.port,
                    ..ServerState::default()
                });
            }
        }
        out
    }

    fn backend_names(&self) -> Vec<String> {
        self.backends.iter().map(|b| b.name.clone()).collect()
    }

    fn server(&mut self, backend: &str, server: &str) -> Option<&mut dyn ServerControl> {
        let be = self.backend_mut(backend)?;
        be.servers
            .iter_mut()
            .find(|s| s.name == server)
            .map(|s| s as &mut dyn ServerControl)
    }

    fn frontend(&mut self, name: &str) -> Option<&mut dyn FrontendControl> {
        self.frontends
            .iter_mut()
            .find(|f| f.name == name)
            .map(|f| f as &mut dyn FrontendControl)
    }

    fn set_global_maxconn(&mut self, value: u32) -> Result<(), String> {
        self.global_maxconn = value;
        Ok(())
    }

    fn cli_sockets(&self) -> Vec<CliSocket> {
        vec![
            CliSocket { address: "/run/admin.sock".into(), level: Level::Admin },
            CliSocket { address: "127.0.0.1:9999".into(), level: Level::User },
        ]
    }
}

// --- helpers -----------------------------------------------------------------------------------

fn run(backend: &mut Mock, level: Level, line: &str) -> Vec<Response> {
    let mut session = Session::new(level);
    parse_line(line)
        .unwrap()
        .iter()
        .map(|cmd| execute(cmd, &mut session, backend))
        .collect()
}

fn text(backend: &mut Mock, level: Level, line: &str) -> String {
    run(backend, level, line)
        .into_iter()
        .map(|r| r.text)
        .collect()
}

fn server_ref(be: &str, srv: &str) -> ServerRef {
    ServerRef {
        backend: be.into(),
        server: srv.into(),
    }
}

/// Parses a `show stat` CSV dump into header-keyed maps, one per data row.
fn csv_rows(dump: &str) -> Vec<BTreeMap<String, String>> {
    let mut lines = dump.lines();
    let header: Vec<String> = lines
        .next()
        .expect("header")
        .trim_start_matches("# ")
        .strip_suffix(',')
        .unwrap_or("")
        .split(',')
        .map(str::to_owned)
        .collect();
    lines
        .map(|l| {
            let cells: Vec<&str> = l.strip_suffix(',').unwrap_or(l).split(',').collect();
            header
                .iter()
                .cloned()
                .zip(cells.into_iter().map(str::to_owned))
                .collect()
        })
        .collect()
}

fn find_row<'a>(
    rows: &'a [BTreeMap<String, String>],
    px: &str,
    sv: &str,
) -> &'a BTreeMap<String, String> {
    rows.iter()
        .find(|r| r["pxname"] == px && r["svname"] == sv)
        .unwrap_or_else(|| panic!("no row {px}/{sv}"))
}

// --- permission levels ------------------------------------------------------------------------

#[test]
fn user_level_is_refused_admin_commands() {
    let mut be = Mock::new();
    assert_eq!(
        text(&mut be, Level::User, "disable server be1/srv1"),
        "Permission denied\n"
    );
    assert_eq!(
        text(&mut be, Level::User, "set weight be1/srv1 5"),
        "Permission denied\n"
    );
    assert_eq!(
        text(&mut be, Level::User, "shutdown session 1"),
        "Permission denied\n"
    );
}

#[test]
fn operator_is_refused_admin_commands_but_runs_operator_ones() {
    let mut be = Mock::new();
    assert_eq!(
        text(&mut be, Level::Operator, "set server be1/srv1 state drain"),
        "Permission denied\n"
    );
    assert_eq!(
        text(&mut be, Level::Operator, "clear counters all"),
        "Permission denied\n"
    );
    assert_eq!(text(&mut be, Level::Operator, "clear counters"), "");
    // (The manual lets an operator do it, and the source of HAProxy does not.)
    assert_eq!(text(&mut be, Level::Operator, "publish backend be1"), "Permission denied\n");
}

#[test]
fn show_map_needs_admin_as_in_haproxy_source() {
    let mut be = Mock::new();
    assert_eq!(
        text(&mut be, Level::Operator, "show map"),
        "Permission denied\n"
    );
    assert_eq!(text(&mut be, Level::Admin, "show map"), "# id (file) description\n");
}

#[test]
fn user_can_show_stats_and_servers() {
    let mut be = Mock::new();
    assert!(!text(&mut be, Level::User, "show stat").is_empty());
    assert!(!text(&mut be, Level::User, "show servers state").is_empty());
    assert!(!text(&mut be, Level::User, "show info").is_empty());
}

#[test]
fn operator_and_user_commands_lower_the_session_level() {
    let mut be = Mock::new();
    let mut session = Session::new(Level::Admin);
    let mut step = |line: &str, session: &mut Session| {
        let cmd = parse_line(line).unwrap().remove(0);
        execute(&cmd, session, &mut be)
    };
    step("expert-mode on", &mut session);
    step("experimental-mode on", &mut session);
    assert_eq!(step("operator", &mut session).text, "");
    assert_eq!(session.level(), Level::Operator);
    assert_eq!(
        step("set maxconn global 10", &mut session).text,
        "Permission denied\n"
    );
    assert_eq!(step("user", &mut session).text, "");
    assert_eq!(session.level(), Level::User);
    // A user session cannot raise itself back to operator.
    assert!(!session.expert() && !session.experimental());
    assert_eq!(step("operator", &mut session).text, "Permission denied\n");
}

#[test]
fn expert_and_experimental_mode_are_recorded() {
    let mut be = Mock::new();
    let mut session = Session::new(Level::Admin);
    let cmd = parse_line("expert-mode on").unwrap().remove(0);
    execute(&cmd, &mut session, &mut be);
    assert!(session.expert());
    let cmd = parse_line("experimental-mode on").unwrap().remove(0);
    execute(&cmd, &mut session, &mut be);
    assert!(session.experimental());
    // Without an argument the mode is told and left as it is.
    for (line, want) in [
        ("expert-mode", "expert-mode is ON\n"),
        ("expert-mode", "expert-mode is ON\n"),
        ("experimental-mode off", ""),
        ("experimental-mode", "experimental-mode is OFF\n"),
    ] {
        let cmd = parse_line(line).unwrap().remove(0);
        assert_eq!(execute(&cmd, &mut session, &mut be).text, want, "{line}");
    }
}

#[test]
fn quit_closes_the_connection() {
    let mut be = Mock::new();
    let r = run(&mut be, Level::User, "quit");
    assert!(r[0].close);
}

// --- error messages ----------------------------------------------------------------------------

#[test]
fn missing_backend_and_server_messages() {
    let mut be = Mock::new();
    assert_eq!(
        text(&mut be, Level::Admin, "disable server nope/srv1"),
        "No such backend.\n"
    );
    assert_eq!(
        text(&mut be, Level::Admin, "disable server be1/nope"),
        "No such server.\n"
    );
    assert_eq!(
        text(&mut be, Level::Admin, "enable server be1"),
        "Require 'backend/server'.\n"
    );
    assert_eq!(
        text(&mut be, Level::Admin, "set weight nope/x 3"),
        "No such backend.\n"
    );
    assert_eq!(
        text(&mut be, Level::Admin, "get weight be1/nope"),
        "No such server.\n"
    );
    assert_eq!(
        text(&mut be, Level::Admin, "disable frontend nofe"),
        "No such frontend.\n"
    );
}

#[test]
fn unknown_commands_use_haproxy_help_text() {
    let mut be = Mock::new();
    // HAProxy only says "Please enter one of ..." for an empty line; any word gets "maybe".
    let out = text(&mut be, Level::User, "shw info");
    assert!(out.starts_with("Unknown command: 'shw', but maybe one of the following ones is a better match:\n"), "{out}");
    assert!(out.contains("\n  show info [desc|json|typed|float]*      : report information about the running process\n"), "{out}");
    let out = text(&mut be, Level::User, "show foo");
    assert!(out.starts_with("Unknown command: 'show', but maybe one of the following ones is a better match:\n  show "), "{out}");
    // HAProxy only says it, with the level of what is no error.
    let mut session = Session::new(Level::User).with_severity(uniproxy_api::Severity::Number);
    assert!(execute(&parse_line("shw").unwrap()[0], &mut session, &mut be).text.starts_with("[6]: Unknown command: 'shw'"));
}

/// The mock says what it was asked for.
#[test]
fn set_server_moves_the_checks_and_the_agent() {
    let mut be = Mock::new();
    let mut say = |words: &str| text(&mut be, Level::Admin, &format!("set server be1/srv1 {words}"));
    for (words, says) in [
        ("check-addr 10.0.0.9", "check Some(10.0.0.9) None"),
        ("check-addr ::1 port 81", "check Some(::1) Some(81)"),
        ("check-port 0", "check None Some(0)"),
        ("agent-addr 10.0.0.9 port 5555", "agent Some(10.0.0.9) Some(5555)"),
        ("agent-port 5556", "agent None Some(5556)"),
        ("agent-send hello\\ you", "send \"hello you\""),
        // In HAProxy's words.
        ("check-addr", "set server <b>/<s> check-addr requires an address and optionally a port."),
        ("agent-port", "set server <b>/<s> agent-port requires a port."),
        ("check-addr nowhere", "invalid addr 'nowhere'"),
        ("check-port x", "provided port is not an integer"),
        ("agent-addr 10.0.0.9 port 65536", "provided port is invalid"),
    ] {
        assert_eq!(say(words), format!("{says}\n"), "{words}");
    }
    assert!(say("colour red").starts_with("usage: set server <backend>/<server> addr | "));
    assert!(say("fqdn a.test").starts_with("'set server fqdn' is not implemented. Change it in the configuration"));
}

#[test]
fn unsupported_commands_say_not_implemented() {
    let mut be = Mock::new();
    let out = text(&mut be, Level::Admin, "show threads");
    assert!(
        out.starts_with("'show threads' is not implemented"),
        "{out}"
    );
    for (line, why) in [("add backend x from y", "and reload"), ("httpclient GET http://10.0.0.1/", "it may reach what they may not"), ("dump ssl cert a.pem", "Private keys")] {
        let out = text(&mut be, Level::Admin, line);
        assert!(out.contains("' is not implemented. ") && out.contains(why), "{out}");
    }
    assert_eq!(text(&mut be, Level::Operator, "purge backend x"), "Permission denied\n");
}

#[test]
fn help_lists_commands_for_the_level() {
    let mut be = Mock::new();
    let out = text(&mut be, Level::User, "help");
    assert!(out.starts_with("The following commands are valid at this level:\n"));
    assert!(out.contains("\n  show info "));
    assert!(!out.contains("\n  disable server "));
}

// --- control commands are reflected in show stat / show servers state -------------------------

#[test]
fn disable_enable_and_weight_are_visible_in_stats() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::Admin, "disable server be1/srv1"), "");
    let rows = csv_rows(&text(&mut be, Level::User, "show stat"));
    assert_eq!(find_row(&rows, "be1", "srv1")["status"], "MAINT");
    assert_eq!(find_row(&rows, "be1", "srv2")["status"], "UP");

    assert_eq!(text(&mut be, Level::Admin, "enable server be1/srv1"), "");
    let rows = csv_rows(&text(&mut be, Level::User, "show stat"));
    assert_eq!(find_row(&rows, "be1", "srv1")["status"], "UP");

    assert_eq!(text(&mut be, Level::Admin, "set weight be1/srv2 42"), "");
    let rows = csv_rows(&text(&mut be, Level::User, "show stat"));
    assert_eq!(find_row(&rows, "be1", "srv2")["weight"], "42");
}

#[test]
fn state_and_maxconn_visible_in_stats_and_servers_state() {
    let mut be = Mock::new();
    text(&mut be, Level::Admin, "set server be1/srv1 state drain");
    text(&mut be, Level::Admin, "set maxconn server be1/srv1 250");
    text(&mut be, Level::Admin, "set server be1/srv2 health down");

    let rows = csv_rows(&text(&mut be, Level::User, "show stat"));
    assert_eq!(find_row(&rows, "be1", "srv1")["status"], "DRAIN");
    assert_eq!(find_row(&rows, "be1", "srv1")["slim"], "250");
    assert_eq!(find_row(&rows, "be1", "srv2")["status"], "DOWN");

    let state = text(&mut be, Level::User, "show servers state be1");
    let mut lines = state.lines();
    assert_eq!(lines.next(), Some("1"));
    assert!(
        lines
            .next()
            .unwrap()
            .starts_with("# be_id be_name srv_id srv_name")
    );
    let row1: Vec<&str> = lines.next().unwrap().split(' ').collect();
    assert_eq!(row1.len(), 25);
    assert_eq!(row1[3], "srv1");
    assert_eq!(row1[5], "2", "op state RUNNING");
    assert_eq!(row1[6], "8", "drain is admin bit 0x08, printed in decimal");
}

#[test]
fn servers_state_reflects_addr_and_weight_changes() {
    let mut be = Mock::new();
    text(
        &mut be,
        Level::Admin,
        "set server be1/srv1 addr 10.9.9.9 port 8443",
    );
    text(&mut be, Level::Admin, "set server be1/srv1 weight 0%");
    let state = text(&mut be, Level::User, "show servers state");
    let row: Vec<&str> = state.lines().nth(2).unwrap().split(' ').collect();
    assert_eq!(row[4], "10.9.9.9");
    assert_eq!(row[7], "0", "uweight 0%");
}

#[test]
fn get_weight_reports_current_and_initial() {
    let mut be = Mock::new();
    text(&mut be, Level::Admin, "set weight be1/srv1 7");
    assert_eq!(
        text(&mut be, Level::User, "get weight be1/srv1"),
        "7 (initial 1)\n"
    );
}

#[test]
fn show_backend_lists_names() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::User, "show backend"), "# name\nbe1\n");
}

#[test]
fn maxconn_global_and_frontend_changes_apply() {
    let mut be = Mock::new();
    text(&mut be, Level::Admin, "set maxconn global 9000");
    assert_eq!(be.global_maxconn, 9000);
    text(&mut be, Level::Admin, "disable frontend fe1");
    let rows = csv_rows(&text(&mut be, Level::User, "show stat"));
    assert_eq!(find_row(&rows, "fe1", "FRONTEND")["status"], "STOP");
    text(&mut be, Level::Admin, "set maxconn frontend fe1 77");
    let rows = csv_rows(&text(&mut be, Level::User, "show stat"));
    assert_eq!(find_row(&rows, "fe1", "FRONTEND")["slim"], "77");
}

#[test]
fn server_lookup_failures_do_not_touch_state() {
    let mut be = Mock::new();
    text(&mut be, Level::Admin, "disable server be1/ghost");
    assert_eq!(be.backends[0].servers[0].admin, AdminState::Ready);
}

#[test]
fn server_cmd_targets_are_structured() {
    // The structured form is what a caller builds for control commands.
    let cmd = Command::Server(ServerCmd::Maxconn {
        target: server_ref("be1", "srv2"),
        value: 5,
    });
    let mut be = Mock::new();
    let mut session = Session::new(Level::Admin);
    assert_eq!(execute(&cmd, &mut session, &mut be).text, "");
    assert_eq!(be.backends[0].servers[1].maxconn, 5);
}

#[test]
fn clear_counters_scopes_are_admin_gated() {
    let mut be = Mock::new();
    let cmd = Command::ClearCounters(CounterScope::All);
    let mut session = Session::new(Level::Operator);
    assert_eq!(
        execute(&cmd, &mut session, &mut be).text,
        "Permission denied\n"
    );
}

#[test]
fn set_global_maxconn_directly() {
    let mut be = Mock::new();
    let r = run(&mut be, Level::Admin, "set maxconn global 1");
    assert_eq!(r[0].text, "");
    assert!(!r[0].error);
}

#[test]
fn a_user_session_cannot_change_the_process_or_raise_its_level() {
    let mut be = Mock::new();
    let mut session = Session::new(Level::Admin);
    let mut step = |line: &str, session: &mut Session| {
        let cmd = parse_line(line).unwrap().remove(0);
        execute(&cmd, session, &mut be)
    };
    assert_eq!(step("user", &mut session).text, "");
    for line in [
        "set maxconn global 5",
        "disable frontend http",
        "operator",
        "expert-mode on",
    ] {
        let r = step(line, &mut session);
        assert_eq!(r.text, "Permission denied\n", "{line}");
        assert!(r.error, "{line}");
    }
    assert_eq!(session.level(), Level::User);
    assert!(!session.expert());
    // How it is answered is its own affair, as in HAProxy.
    assert_eq!((step("set severity-output string", &mut session).text, step("set timeout cli 30", &mut session).text), Default::default());
    assert_eq!((session.severity(), session.timeout_cli()), (uniproxy_api::Severity::String, Some(30)));
    assert_eq!(step("operator", &mut session).text, "[ERR]: Permission denied\n");
    step("set severity-output none", &mut session);
    assert_eq!(step("show cli level", &mut session).text, "user\n");
    assert!(!step("show cli sockets", &mut session).error);
}

#[test]
fn show_cli_sockets_lists_address_and_level_with_the_header() {
    let mut be = Mock::new();
    assert_eq!(
        text(&mut be, Level::User, "show cli sockets"),
        "# socket lvl processes\n/run/admin.sock admin all\n127.0.0.1:9999 user all\n"
    );
}

#[test]
fn set_timeout_cli_takes_whole_seconds_and_is_kept_by_the_session() {
    let mut be = Mock::new();
    let mut session = Session::new(Level::Admin);
    let mut step = |line: &str, session: &mut Session| {
        let cmd = parse_line(line).unwrap().remove(0);
        execute(&cmd, session, &mut be)
    };
    assert_eq!(step("set timeout cli 30", &mut session).text, "");
    assert_eq!(session.timeout_cli(), Some(30));
    for bad in ["set timeout cli 0", "set timeout cli -3", "set timeout cli 1s"] {
        assert_eq!(step(bad, &mut session).text, "Invalid timeout value.\n", "{bad}");
    }
    assert_eq!(step("set timeout cli", &mut session).text, "Expects an integer value.\n");
    assert_eq!(step("set timeout server 5", &mut session).text, "'set timeout' only supports 'cli'.\n");
    assert_eq!(session.timeout_cli(), Some(30));
}

#[test]
fn severity_output_prefixes_feedback_and_errors_but_not_show_output() {
    let mut be = Mock::new();
    let mut session = Session::new(Level::Admin);
    let mut step = |line: &str, session: &mut Session| {
        let cmd = parse_line(line).unwrap().remove(0);
        execute(&cmd, session, &mut be)
    };
    assert_eq!(step("set severity-output number", &mut session).text, "");
    assert_eq!(session.severity(), uniproxy_api::Severity::Number);
    assert_eq!(step("set maxconn global 0", &mut session).text, "");
    assert_eq!(step("disable frontend nope", &mut session).text, "[3]: No such frontend.\n");
    assert_eq!(step("show version", &mut session).text, "[6]: 3.0-test\n");
    assert!(step("show backend", &mut session).text.starts_with("# name\n"));
    assert!(step("show map nope", &mut session).text.starts_with("[3]: Unknown map identifier."));
    assert_eq!(step("set severity-output string", &mut session).text, "");
    assert_eq!(step("disable frontend nope", &mut session).text, "[ERR]: No such frontend.\n");
    assert_eq!(step("set severity-output none", &mut session).text, "");
    assert_eq!(step("disable frontend nope", &mut session).text, "No such frontend.\n");
    assert!(step("set severity-output loud", &mut session).error);
}

#[test]
fn show_version_is_the_version_line_for_users_and_the_bad_forms_are_refused() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::User, "show version"), "3.0-test\n");
    assert_eq!(text(&mut be, Level::Admin, "show version"), "3.0-test\n");
    // Only the exact form: a word after it is not silently ignored.
    assert!(run(&mut be, Level::User, "show version now")[0].error);
}

fn session(id: u64) -> SessionRow {
    SessionRow {
        id,
        proto: "tcpv4",
        client: "192.0.2.9:5000".into(),
        frontend: "web".into(),
        server: None,
        age: Duration::from_secs(63),
        requests: 2,
        quic: None,
    }
}

#[test]
fn show_sess_lists_connections_as_haproxy_does_and_shutdown_session_ends_one() {
    let mut be = Mock::new();
    let server = Some(ServerRef { backend: "app".into(), server: "s1".into() });
    be.sessions = vec![SessionRow { server, ..session(0x1a) }, session(9)];
    assert_eq!(
        text(&mut be, Level::Operator, "show sess"),
        "0x1a: proto=tcpv4 src=192.0.2.9:5000 fe=web be=app srv=s1 age=1m3s requests=2\n\
         0x9: proto=tcpv4 src=192.0.2.9:5000 fe=web be=<NONE> srv=<none> age=1m3s requests=2\n"
    );
    assert_eq!(text(&mut be, Level::Operator, "show sess 0x9").lines().count(), 1);
    assert_eq!(text(&mut be, Level::Operator, "show sess 0x8"), "Session not found.\n");
    assert_eq!(text(&mut be, Level::Operator, "show sess backend nowhere"), "No such backend.\n");
    be.sessions_not_given = 5;
    assert!(text(&mut be, Level::Operator, "show sess all").ends_with("# 2 of 7: the oldest\n"));

    // Users see no connections: the listing shows the clients.
    assert_eq!(text(&mut be, Level::User, "show sess"), "Permission denied\n");
    assert_eq!(text(&mut be, Level::Operator, "shutdown session 0x9"), "Permission denied\n");
    assert_eq!(text(&mut be, Level::Admin, "shutdown session 0x9"), "");
    assert_eq!(be.sessions.len(), 1);
    assert_eq!(text(&mut be, Level::Admin, "shutdown session 0x9"), "No such session (use 'show sess').\n");
}

#[test]
fn show_schema_json_describes_show_info_and_show_stat() {
    let mut be = Mock::new();
    let schema = text(&mut be, Level::User, "show schema json");
    assert!(schema.starts_with("{\"$schema\""), "{schema}");
    for part in ["\"title\":\"Info\"", "\"title\":\"Stat\"", "\"processNum\"", "\"objType\"", "\"proxyId\""] {
        assert!(schema.contains(part), "{part}: {schema}");
    }
    let count = |c: char| schema.chars().filter(|&x| x == c).count();
    assert_eq!((count('{'), count('[')), (count('}'), count(']')), "{schema}");
}

#[test]
fn get_var_reads_process_variables_and_set_var_needs_experimental_mode_and_operator() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::Operator, "get var proc.limit"), "Variable not found.\n");
    assert_eq!(text(&mut be, Level::Operator, "get var txn.id"), "Variable not found.\n", "only proc. names");
    assert_eq!(text(&mut be, Level::User, "get var proc.limit"), "Permission denied\n");
    // `set var` is for experimental mode only, as in HAProxy.
    assert_eq!(
        text(&mut be, Level::Operator, "set var proc.limit fmt 10"),
        "This command is restricted to experimental mode only.\n"
    );
    let mut session = Session::new(Level::Admin);
    for cmd in parse_line("experimental-mode on").unwrap() {
        execute(&cmd, &mut session, &mut be);
    }
    for cmd in parse_line("set var proc.limit fmt 10  and  more").unwrap() {
        assert!(!execute(&cmd, &mut session, &mut be).error);
    }
    let shown = execute(&parse_line("get var proc.limit").unwrap()[0], &mut session, &mut be);
    assert_eq!(shown.text, "proc.limit: type=str value=<10 and more>\n");
    assert_eq!(be.process.get("proc.limit").map(String::as_str), Some("10 and more"));
}

#[test]
fn set_var_takes_fmt_texts_only_and_says_so_for_expressions() {
    let mut be = Mock::new();
    let mut session = Session::new(Level::Admin);
    let on = execute(&parse_line("experimental-mode on").unwrap()[0], &mut session, &mut be);
    assert!(!on.error);
    let expr = execute(&parse_line("set var proc.x expr int(1)").unwrap()[0], &mut session, &mut be);
    assert!(expr.error, "expressions are not evaluated here: {}", expr.text);
}

#[test]
fn anonymized_mode_hides_names_and_addresses_under_the_session_key() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::Operator, "show anon"), "Anonymized mode disabled\n");
    let mut session = Session::new(Level::Admin);
    let mut run = |line: &str, be: &mut Mock| -> String {
        parse_line(line).unwrap().iter().map(|c| execute(c, &mut session, be).text).collect()
    };
    let plain = run("show backend", &mut be);
    assert!(plain.contains("be1"), "{plain}");
    run("set anon on 42", &mut be);
    let shown = run("show anon", &mut be);
    assert_eq!(shown, "Anonymized mode enabled\nKey : 42\n", "the key is for operators and above");
    let hidden = run("show backend", &mut be);
    assert!(!hidden.contains("be1"), "{hidden}");
    assert!(hidden.contains(&anon_hash(42, "be1")), "{hidden}");
    run("set anon off", &mut be);
    assert_eq!(run("show backend", &mut be), plain);
    // Turning the mode on is an admin command; a user session sees it off and cannot change it.
    let mut user = Session::new(Level::User);
    assert_eq!(execute(&parse_line("set anon on 5").unwrap()[0], &mut user, &mut be).text, "Permission denied\n");
    assert_eq!(execute(&parse_line("show anon").unwrap()[0], &mut user, &mut be).text, "Anonymized mode disabled\n");
}

fn anon_hash(key: u32, word: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ u64::from(key);
    for b in word.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 29;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 32;
    format!("{:06x}", h & 0x00ff_ffff)
}

#[test]
fn set_anon_refuses_a_key_when_turning_off_and_a_bad_global_key() {
    let mut be = Mock::new();
    let mut s = Session::new(Level::Admin);
    let off_with_key = execute(&parse_line("set anon off 4").unwrap()[0], &mut s, &mut be);
    assert!(off_with_key.error);
    assert_eq!(off_with_key.text, "Key can't be added while disabling anonymized mode\n");
    assert!(matches!(parse_line("set anon on 0").unwrap()[0], Command::Invalid { .. } | Command::SetAnon { .. }));
    let zero = execute(&parse_line("set anon global-key 4294967296").unwrap()[0], &mut s, &mut be);
    assert!(zero.error);
}
