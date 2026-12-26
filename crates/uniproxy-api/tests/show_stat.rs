//! Which rows `show stat` gives, and what of them: the selector, `up` and `no-maint`, and the level of the socket.

use uniproxy_api::{Backend, FrontendControl, Info, Level, ProxyKind, ServerControl, ServerState, Session, StatRow, execute, parse_line};

struct Rows;

impl Backend for Rows {
    fn info(&self) -> Info {
        Info::default()
    }
    fn stats(&self) -> Vec<StatRow> {
        let row = |kind, iid: &str, sid: &str, px: &str, sv: &str, status: &str| {
            let mut r = StatRow::new(kind);
            for (name, value) in [("iid", iid), ("sid", sid), ("pxname", px), ("svname", sv), ("status", status), ("addr", "10.0.0.1:80"), ("algo", "roundrobin"), ("cookie", "srv1")] {
                r.set(name, value);
            }
            r
        };
        vec![
            row(ProxyKind::Frontend, "1", "0", "web", "FRONTEND", "OPEN"),
            row(ProxyKind::Server, "2", "1", "app", "a", "UP 1/3"),
            row(ProxyKind::Server, "2", "2", "app", "b", "DOWN"),
            row(ProxyKind::Server, "2", "3", "app", "c", "DOWN 1/2"),
            row(ProxyKind::Server, "2", "4", "app", "d", "MAINT (via x/y)"),
            row(ProxyKind::Backend, "2", "0", "app", "BACKEND", "UP"),
        ]
    }
    fn servers(&self) -> Vec<ServerState> {
        Vec::new()
    }
    fn backend_names(&self) -> Vec<String> {
        Vec::new()
    }
    fn server(&mut self, _: &str, _: &str) -> Option<&mut dyn ServerControl> {
        None
    }
    fn frontend(&mut self, _: &str) -> Option<&mut dyn FrontendControl> {
        None
    }
}

fn run(level: Level, command: &str) -> String {
    let mut session = Session::new(level);
    parse_line(command).unwrap().iter().map(|c| execute(c, &mut session, &mut Rows).text).collect()
}

/// `svname` and `status` of each row.
fn rows(command: &str) -> Vec<String> {
    let said = run(Level::Admin, command);
    let cells = |l: &str| l.split(',').map(str::to_owned).collect::<Vec<_>>();
    said.lines().skip(1).map(cells).map(|c| format!("{} {}", c[1], c[17])).collect()
}

#[test]
fn the_selector_takes_a_number_or_a_name_a_mask_and_a_server() {
    let all = ["FRONTEND OPEN", "a UP 1/3", "b DOWN", "c DOWN 1/2", "d MAINT (via x/y)", "BACKEND UP"];
    assert_eq!(rows("show stat"), all);
    // What exporters ask for: frontends, backends and servers of all proxies.
    assert_eq!(rows("show stat -1 7 -1"), all);
    assert_eq!(rows("show stat domain proxy -1 7 -1"), all);
    assert_eq!(rows("show stat -1 1 -1"), all[..1]);
    assert_eq!(rows("show stat app 4 3"), all[3..4]);
    assert_eq!(rows("show stat 2 6 2"), [all[2], all[5]]);
    assert!(rows("show stat 9 -1 -1").is_empty());
    for wrong in ["show stat nope -1 -1", "show stat 0 -1 -1"] {
        assert_eq!(run(Level::Admin, wrong), "No such proxy.\n");
    }
    assert_eq!(run(Level::Admin, "show stat domain moon"), "Invalid statistics domain.\n");
}

/// A server that is on its way up is shown, and the backend says how many are up.
#[test]
fn servers_that_are_down_or_in_maintenance_are_left_out() {
    assert_eq!(rows("show stat up"), ["FRONTEND OPEN", "a UP 1/3", "c DOWN 1/2", "BACKEND UP (1/4)"]);
    assert_eq!(rows("show stat no-maint"), ["FRONTEND OPEN", "a UP 1/3", "b DOWN", "c DOWN 1/2", "BACKEND UP (1/4)"]);
}

/// The level of the socket counts, not what the session has made of it.
#[test]
fn where_the_servers_are_is_for_operators() {
    let shows = |level, command| ["10.0.0.1:80", "roundrobin", ",srv1,"].map(|what| run(level, command).contains(what));
    assert_eq!(shows(Level::User, "show stat"), [false; 3]);
    assert_eq!(shows(Level::Operator, "show stat"), [true; 3]);
    assert_eq!(shows(Level::Admin, "user;show stat"), [true; 3]);
}
