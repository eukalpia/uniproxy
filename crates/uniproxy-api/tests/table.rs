//! Executor tests for `show table`, `clear table`, `set table`, `show activity` and `show threads`
//! against a mock stick table. The formats follow HAProxy's stick-table dump: the header line,
//! then `<ptr>: key=<k> use=<n> exp=<ms> shard=<n>` and one `<label>=<value>` per stored data type.

use std::time::Duration;

use uniproxy_api::{
    Activity, Backend, Command, Info, Level, Resolver, ServerControl, ServerState, Session, StatRow,
    StickTable, TableEntry, TableSummary, TableValue, ThreadActivity, execute, parse_line,
};

fn value(name: &str, index: u32, label: &str, v: i128) -> TableValue {
    TableValue { name: name.into(), index, label: label.into(), value: v }
}

fn entry(key: &str, data: Vec<TableValue>) -> TableEntry {
    TableEntry { ptr: "0xabc".into(), key: key.into(), use_count: 2, expire_ms: 1500, data }
}

struct MockTable {
    entries: Vec<TableEntry>,
}

impl StickTable for MockTable {
    fn summary(&self) -> TableSummary {
        TableSummary {
            name: "t".into(),
            key_type: "ip".into(),
            size: 100,
            used: self.entries.len(),
            data_types: vec!["gpc0".into(), "gpc".into(), "conn_rate".into()],
        }
    }
    fn entries(&self) -> Vec<TableEntry> {
        self.entries.clone()
    }
    fn set(&mut self, key: &str, data: &[(String, String)]) -> Result<(), String> {
        if key == "bad" {
            return Err("Invalid key".into());
        }
        let pos = match self.entries.iter().position(|e| e.key == key) {
            Some(p) => p,
            None => {
                self.entries.push(entry(key, Vec::new()));
                self.entries.len() - 1
            }
        };
        for (ty, text) in data {
            if ty != "gpc0" {
                return Err("Data type not stored in this table".into());
            }
            let v: i128 = text.parse().map_err(|_| "Require a valid integer value to store".to_string())?;
            let e = &mut self.entries[pos];
            e.data.retain(|d| d.label != "gpc0");
            e.data.push(value("gpc0", 0, "gpc0", v));
        }
        Ok(())
    }
    fn remove(&mut self, key: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.key != key);
        before != self.entries.len()
    }
    fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }
}

struct Mock {
    table: MockTable,
    activity: Option<Activity>,
    resolvers: Vec<Resolver>,
}

impl Mock {
    fn new() -> Self {
        Mock {
            table: MockTable {
                entries: vec![
                    entry(
                        "10.0.0.1",
                        vec![
                            value("gpc0", 0, "gpc0", 7),
                            value("conn_rate", 0, "conn_rate(30000)", 5),
                        ],
                    ),
                    entry("10.0.0.2", vec![value("gpc", 1, "gpc1", 3)]),
                ],
            },
            activity: None,
            resolvers: Vec::new(),
        }
    }
}

impl Backend for Mock {
    fn info(&self) -> Info {
        Info::default()
    }
    fn stats(&self) -> Vec<StatRow> {
        Vec::new()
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
    fn frontend(&mut self, _: &str) -> Option<&mut dyn uniproxy_api::FrontendControl> {
        None
    }
    fn tables(&self) -> Vec<TableSummary> {
        vec![self.table.summary()]
    }
    fn table(&mut self, name: &str) -> Option<&mut dyn StickTable> {
        (name == "t").then_some(&mut self.table as &mut dyn StickTable)
    }
    fn activity(&self) -> Option<Activity> {
        self.activity.clone()
    }
    fn resolvers(&self) -> Vec<Resolver> {
        self.resolvers.clone()
    }
}

fn text(be: &mut Mock, level: Level, line: &str) -> String {
    let mut session = Session::new(level);
    parse_line(line)
        .unwrap()
        .iter()
        .map(|cmd| execute(cmd, &mut session, be).text)
        .collect()
}

#[test]
fn dump_prints_header_then_key_use_exp_and_data_in_order() {
    let mut be = Mock::new();
    assert_eq!(
        text(&mut be, Level::Operator, "show table t"),
        "# table: t, type: ip, size:100, used:2\n\
         0xabc: key=10.0.0.1 use=2 exp=1500 shard=0 gpc0=7 conn_rate(30000)=5\n\
         0xabc: key=10.0.0.2 use=2 exp=1500 shard=0 gpc1=3\n"
    );
}

#[test]
fn user_level_gets_the_header_and_the_privilege_line_only() {
    let mut be = Mock::new();
    assert_eq!(
        text(&mut be, Level::User, "show table t"),
        "# table: t, type: ip, size:100, used:2\n# contents not dumped due to insufficient privileges\n"
    );
}

#[test]
fn list_of_tables_has_one_line_per_table() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::User, "show table"), "# table: t, type: ip, size:100, used:2\n");
}

#[test]
fn filters_compare_scalars_and_array_elements() {
    let mut be = Mock::new();
    let out = text(&mut be, Level::Operator, "show table t data.conn_rate ge 5");
    assert!(out.contains("key=10.0.0.1 ") && !out.contains("key=10.0.0.2 "), "{out}");
    // HAProxy spells an array element `gpc[1]`.
    let out = text(&mut be, Level::Operator, "show table t data.gpc[1] eq 3");
    assert!(out.contains("key=10.0.0.2 ") && !out.contains("key=10.0.0.1 "), "{out}");
    // An entry without the data type never matches.
    let out = text(&mut be, Level::Operator, "show table t data.gpc0 lt 100 data.conn_rate gt 0");
    assert!(out.contains("key=10.0.0.1 ") && !out.contains("key=10.0.0.2 "), "{out}");
}

#[test]
fn filter_errors_follow_haproxy() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::Operator, "show table t data.nope gt 1"), "Filter entry #1: Unknown data type\n");
    assert_eq!(
        text(&mut be, Level::Operator, "show table t data.http_req_cnt gt 1"),
        "Filter entry #1: Data type not stored in this table\n"
    );
    assert_eq!(
        text(&mut be, Level::Operator, "show table t data.gpc0 gt x"),
        "Filter entry #1: Require a valid integer value to compare against\n"
    );
    assert_eq!(text(&mut be, Level::User, "show table nope"), "No such table\n");
}

#[test]
fn key_selects_one_entry() {
    let mut be = Mock::new();
    let out = text(&mut be, Level::Operator, "show table t key 10.0.0.2");
    assert!(out.ends_with("gpc1=3\n") && out.contains("key=10.0.0.2 "), "{out}");
    assert!(!out.contains("10.0.0.1"), "{out}");
}

#[test]
fn clear_without_arguments_clears_all_and_keys_and_filters_are_selective() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::Operator, "clear table t key 10.0.0.1"), "");
    assert_eq!(be.table.entries.len(), 1);
    assert_eq!(text(&mut be, Level::Operator, "clear table t data.gpc[1] gt 100"), "");
    assert_eq!(be.table.entries.len(), 1, "a filter that matches nothing removes nothing");
    assert_eq!(text(&mut be, Level::Operator, "clear table t"), "");
    assert!(be.table.entries.is_empty());
    assert_eq!(text(&mut be, Level::Operator, "clear table nope"), "No such table\n");
}

#[test]
fn clear_needs_operator_level() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::User, "clear table t"), "Permission denied\n");
    assert_eq!(be.table.entries.len(), 2);
}

#[test]
fn set_passes_pairs_to_the_table_and_reports_its_errors() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::Operator, "set table t key 10.0.0.9 data.gpc0 4"), "");
    assert!(text(&mut be, Level::Operator, "show table t key 10.0.0.9").contains(" gpc0=4\n"));
    assert_eq!(
        text(&mut be, Level::Operator, "set table t key bad data.gpc0 4"),
        "Invalid key\n"
    );
    assert_eq!(
        text(&mut be, Level::Operator, "set table t key 10.0.0.9 data.gpc1 4"),
        "Data type not stored in this table\n"
    );
    assert_eq!(text(&mut be, Level::User, "set table t key 10.0.0.9 data.gpc0 4"), "Permission denied\n");
}

#[test]
fn activity_and_threads_report_the_backend_or_say_not_implemented() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::Operator, "show activity"), "'show activity' is not implemented.\n");
    assert_eq!(text(&mut be, Level::User, "show threads"), "'show threads' is not implemented.\n");

    let thread = |loops, lag_ms| ThreadActivity { loops, ran: 10 * loops, tasks: 3, ready: 1, busy: 50, lag_ms };
    be.activity = Some(Activity { up: Duration::from_micros(61_000_007), overload: "pressure", threads: vec![thread(5, 0), thread(7, 12)] });
    // Without the date, which is the first line.
    let mut lines = |command: &str| -> String { text(&mut be, Level::Operator, command).lines().skip(1).map(|l| format!("{l}\n")).collect() };
    assert_eq!(
        lines("show activity"),
        "uptime_now: 61.000007\ntasksw: 120 [ 50 70 ]\ncurr_rq: 2 [ 1 1 ]\nloops: 12 [ 5 7 ]\navg_cpu_pct: 50 [ 50 50 ]\ntasks: 6 [ 3 3 ]\nloop_lag_ms: 12 [ 0 12 ]\noverload_level: pressure\n"
    );
    assert_eq!(lines("show activity -1"), lines("show activity"));
    assert!(lines("show activity 0").contains("\nloops: 12\n"));
    assert!(lines("show activity 2").contains("\nloops: 7\n"));
    assert_eq!(text(&mut be, Level::Operator, "show activity 3"), "Thread ID number must be between -1 and nbthread\n");
    assert_eq!(
        text(&mut be, Level::User, "show threads"),
        "  Thread 1 : act=1 rq=1 tasks=3 loops=5 tasksw=50 cpu=50% lag=0ms\n  Thread 2 : act=1 rq=1 tasks=3 loops=7 tasksw=70 cpu=50% lag=12ms\n"
    );
    assert_eq!(text(&mut be, Level::User, "show activity"), "Permission denied\n");
}

#[test]
fn parsed_commands_keep_their_keyword_names() {
    assert_eq!(Command::ShowThreads.keyword().as_deref(), Some("show threads"));
    assert_eq!(
        Command::ShowActivity { thread: None }.keyword().as_deref(),
        Some("show activity")
    );
}

#[test]
fn resolvers_are_shown_as_by_haproxy() {
    let mut be = Mock::new();
    assert_eq!(text(&mut be, Level::User, "show resolvers"), "No resolvers found\n");
    let resolver = |id: &str, n| Resolver { id: id.into(), servers: vec![("10.0.0.2:53".into(), vec![("sent", n), ("tcp_fallback", 0)])] };
    be.resolvers = vec![resolver("dns", 7), resolver("corp", 8)];
    let corp = "Resolvers section corp\n nameserver 10.0.0.2:53:\n  sent:         8\n  tcp_fallback: 0\n";
    let dns = corp.replace("corp", "dns").replace('8', "7");
    assert_eq!(text(&mut be, Level::User, "show resolvers"), format!("{dns}{corp}"));
    assert_eq!(text(&mut be, Level::User, "show resolvers corp"), corp);
    assert_eq!(text(&mut be, Level::User, "show resolvers other"), "Can't find that resolvers section\n");
    assert!(!matches!(parse_line("show resolvers a b").unwrap()[0], Command::ShowResolvers { .. }));
}

#[test]
fn show_table_stops_at_the_output_bound() {
    let big_key = "k".repeat(4096);
    let mut be = Mock {
        table: MockTable {
            entries: (0..5000).map(|_| entry(&big_key, vec![])).collect(),
        },
        activity: None,
        resolvers: Vec::new(),
    };
    let out = text(&mut be, Level::Operator, "show table t");
    assert!(out.len() <= 16 * 1024 * 1024 + 128, "len={}", out.len());
    assert!(out.ends_with("# output truncated at 16777216 bytes\n"));
}
