//! Commands on maps and ACLs (management.txt 9.3): how they are read, and what they answer.

use std::cell::RefCell;

use uniproxy_api::*;

fn one(line: &str) -> Command {
    let mut all = parse_line(line).unwrap_or_else(|e| panic!("{line}: {e}"));
    assert_eq!(all.len(), 1, "{line}");
    all.remove(0)
}

fn map(line: &str) -> MapCmd {
    match one(line) {
        Command::Map(m) => m,
        other => panic!("{line}: {other:?}"),
    }
}

#[test]
fn commands_are_read() {
    use MapKind::{Acl, Map};
    let name = || "m".to_string();
    let key = |k: &str| MapEntry::Key(k.into());
    let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
    for (line, want) in [
        ("show map", MapCmd::List { kind: Map }),
        ("show acl", MapCmd::List { kind: Acl }),
        ("show map @2 m", MapCmd::Show { kind: Map, version: Some(2), name: name() }),
        ("show acl #3", MapCmd::Show { kind: Acl, version: None, name: "#3".into() }),
        ("get acl m 10.1.1.1", MapCmd::Get { kind: Acl, name: name(), value: "10.1.1.1".into() }),
        ("add map m k v", MapCmd::Add { kind: Map, version: None, name: name(), entries: vec![pair("k", "v")] }),
        ("add acl @7 m k", MapCmd::Add { kind: Acl, version: Some(7), name: name(), entries: vec![pair("k", "")] }),
        ("del map m k", MapCmd::Del { kind: Map, name: name(), entry: key("k") }),
        ("del acl m #0x1f", MapCmd::Del { kind: Acl, name: name(), entry: MapEntry::Id(0x1f) }),
        ("del acl m #1f", MapCmd::Del { kind: Acl, name: name(), entry: key("#1f") }),
        ("set map m k v", MapCmd::Set { name: name(), entry: key("k"), value: "v".into() }),
        ("clear acl @1 m", MapCmd::Clear { kind: Acl, version: Some(1), name: name() }),
        ("prepare map m", MapCmd::Prepare { kind: Map, name: name() }),
        ("commit acl @4 m", MapCmd::Commit { kind: Acl, version: 4, name: name() }),
    ] {
        assert_eq!(map(line), want, "{line}");
    }
    let lines = "k1 v1\n  k2   value with blanks \n\nk3\n";
    let entries = |line| match parse_line_with_payload(line, Some(lines)).unwrap().remove(0) {
        Command::Map(MapCmd::Add { entries, .. }) => entries,
        other => panic!("{other:?}"),
    };
    assert_eq!(entries("add map m <<"), [pair("k1", "v1"), pair("k2", "value with blanks"), pair("k3", "")]);
    assert_eq!(entries("add acl m <<"), [pair("k1 v1", ""), pair("k2   value with blanks", ""), pair("k3", "")]);
}

#[test]
fn mistakes_say_what_is_expected() {
    for line in [
        "show map @x m", "show map @1", "show map a b", "get map m", "add map m k", "add acl m k v", "add map @-1 m k v",
        "del map m", "del map @1 m k", "set map m k", "clear map", "prepare map", "prepare map @1 m", "commit map m", "commit map @1",
    ] {
        assert!(matches!(one(line), Command::Invalid { .. }), "{line}: {:?}", one(line));
    }
    assert!(!matches!(one("set acl m k v"), Command::Map(_)));
}

#[derive(Default)]
struct Fake;

thread_local! {
    static CALLS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn row(id: u64, key: &str, value: &str) -> MapRow {
    MapRow { id, key: key.into(), value: value.into() }
}

struct Table;

impl MapTable for Table {
    fn page(&self, version: Option<u32>, from: usize, _: usize) -> Option<(Vec<MapRow>, Option<usize>)> {
        match (version, from) {
            (None, 0) => Some((vec![row(0x10, "a", "1")], Some(5))),
            (None, 5) => Some((vec![row(0x11, "evil\n0x12 b", "\x1b[2J")], None)),
            _ => None,
        }
    }
    fn lookup(&self, _: &str) -> Vec<MapMatch> {
        vec![
            MapMatch { method: "ip", icase: false, indexed: true, entry: Some(row(1, "10.0.0.0/8", "lan")) },
            MapMatch { method: "sub", icase: true, indexed: false, entry: None },
        ]
    }
    fn add(&self, version: Option<u32>, entries: &[(String, String)]) -> Result<(), String> {
        CALLS.with_borrow_mut(|c| c.push(format!("add {version:?} {entries:?}")));
        if entries.iter().any(|(k, _)| k == "bad") { Err("'bad' is not an IP address".into()) } else { Ok(()) }
    }
    fn del(&self, entry: &MapEntry) -> bool {
        *entry == MapEntry::Id(0x10)
    }
    fn set(&self, entry: &MapEntry, _: &str) -> bool {
        *entry == MapEntry::Key("a".into())
    }
    fn clear(&self, version: Option<u32>) -> Result<(), String> {
        version.map_or(Ok(()), |v| Err(format!("there is no version {v}")))
    }
    fn prepare(&self) -> Result<u32, String> {
        Ok(3)
    }
    fn commit(&self, version: u32) -> Result<(), String> {
        if version == 3 { Ok(()) } else { Err(format!("there is no version {version}")) }
    }
}

impl Backend for Fake {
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
    fn frontend(&mut self, _: &str) -> Option<&mut dyn FrontendControl> {
        None
    }
    fn maps(&self, _: MapKind) -> Vec<MapSummary> {
        vec![MapSummary { id: 2, name: "hosts.map".into(), entries: 7, version: 1, last_version: 3 }]
    }
    fn map(&self, _: MapKind, name: &str) -> Option<Box<dyn MapTable>> {
        (name == "m").then(|| Box::new(Table) as Box<dyn MapTable>)
    }
}

fn ask(line: &str) -> String {
    let mut session = Session::new(Level::Admin);
    execute(&one(line), &mut session, &mut Fake).text
}

#[test]
fn answers_are_those_of_haproxy() {
    for (line, want) in [
        ("show map", "# id (file) description\n2 (hosts.map) a file used by map. curr_ver=1 next_ver=3 entry_cnt=7\n"),
        // What a client has put into a map cannot pretend to be another entry.
        ("show map m", "0x10 a 1\n0x11 evil\\x0a0x12 b \\x1b[2J\n"),
        ("show acl m", "0x10 a\n0x11 evil\\x0a0x12 b\n"),
        ("show map @9 m", "There is no such version.\n"),
        ("show map other", "Unknown map identifier. Please use #<id> or <file>.\n"),
        ("get acl other x", "Unknown ACL identifier. Please use #<id> or <file>.\n"),
        (
            "get map m 10.1.1.1",
            "type=ip, case=sensitive, found=yes, idx=tree, key=\"10.0.0.0/8\", value=\"lan\", type=\"str\"\ntype=sub, case=insensitive, found=no\n",
        ),
        (
            "get acl m 10.1.1.1",
            "type=ip, case=sensitive, match=yes, idx=tree, pattern=\"10.0.0.0/8\"\ntype=sub, case=insensitive, match=no\n",
        ),
        ("add map @2 m k v", ""),
        ("add acl m bad", "'bad' is not an IP address\n"),
        ("del map m #0x10", ""),
        ("del map m b", "Key not found.\n"),
        ("set map m a 5", ""),
        ("set map m b 5", "Key not found.\n"),
        ("clear map m", ""),
        ("clear map @8 m", "there is no version 8\n"),
        ("prepare map m", "New version created: 3\n"),
        ("commit map @3 m", ""),
        ("commit map @4 m", "there is no version 4\n"),
    ] {
        assert_eq!(ask(line), want, "{line}");
    }
    assert_eq!(CALLS.take(), ["add Some(2) [(\"k\", \"v\")]", "add None [(\"bad\", \"\")]"]);
}

struct HugeMap {
    pages: std::cell::Cell<usize>,
}

impl MapTable for HugeMap {
    fn page(&self, version: Option<u32>, from: usize, max: usize) -> Option<(Vec<MapRow>, Option<usize>)> {
        if version.is_some() {
            return None;
        }
        self.pages.set(self.pages.get() + 1);
        let key = vec![b'k'; 2048];
        let val = vec![b'v'; 2048];
        let count = max.min(5_000usize.saturating_sub(from));
        let rows = (0..count).map(|i| MapRow { id: (from + i) as u64, key: key.clone(), value: val.clone() }).collect();
        let next = (from + count < 5_000).then_some(from + count);
        Some((rows, next))
    }
    fn lookup(&self, _: &str) -> Vec<MapMatch> { Vec::new() }
    fn add(&self, _: Option<u32>, _: &[(String, String)]) -> Result<(), String> { Ok(()) }
    fn del(&self, _: &MapEntry) -> bool { false }
    fn set(&self, _: &MapEntry, _: &str) -> bool { false }
    fn clear(&self, _: Option<u32>) -> Result<(), String> { Ok(()) }
    fn prepare(&self) -> Result<u32, String> { Ok(1) }
    fn commit(&self, _: u32) -> Result<(), String> { Ok(()) }
}

struct HugeBackend {
    pages: std::rc::Rc<std::cell::Cell<usize>>,
}

impl Backend for HugeBackend {
    fn info(&self) -> Info { Info::default() }
    fn stats(&self) -> Vec<StatRow> { Vec::new() }
    fn servers(&self) -> Vec<ServerState> { Vec::new() }
    fn backend_names(&self) -> Vec<String> { Vec::new() }
    fn server(&mut self, _: &str, _: &str) -> Option<&mut dyn ServerControl> { None }
    fn frontend(&mut self, _: &str) -> Option<&mut dyn FrontendControl> { None }
    fn map(&self, _: MapKind, name: &str) -> Option<Box<dyn MapTable>> {
        (name == "big").then(|| Box::new(HugeMap { pages: std::cell::Cell::new(0) }) as Box<dyn MapTable>)
    }
}

#[test]
fn show_map_stops_at_the_output_bound() {
    let mut be = HugeBackend { pages: std::rc::Rc::new(std::cell::Cell::new(0)) };
    let mut session = Session::new(Level::Admin);
    let reply = execute(&one("show map big"), &mut session, &mut be);
    assert!(reply.text.len() <= 16 * 1024 * 1024 + 128, "len={}", reply.text.len());
    assert!(reply.text.ends_with("# output truncated at 16777216 bytes\n"), "tail={:?}", &reply.text[reply.text.len().saturating_sub(80)..]);
    let _ = &be.pages;
}
