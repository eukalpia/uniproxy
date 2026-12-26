//! Output-format tests: the `show stat` CSV header must equal the field list of management.txt
//! 9.1, field order included, and `show info` keeps HAProxy's names and line format.

use uniproxy_api::fields::{INFO, STAT};
use uniproxy_api::{Format, Info, InfoOpts, ProxyKind, StatRow};

/// management.txt section 9.1, static fields 0..=118, in order.
const DOC_9_1_FIELDS: &[&str] = &[
    "pxname",
    "svname",
    "qcur",
    "qmax",
    "scur",
    "smax",
    "slim",
    "stot",
    "bin",
    "bout",
    "dreq",
    "dresp",
    "ereq",
    "econ",
    "eresp",
    "wretr",
    "wredis",
    "status",
    "weight",
    "act",
    "bck",
    "chkfail",
    "chkdown",
    "lastchg",
    "downtime",
    "qlimit",
    "pid",
    "iid",
    "sid",
    "throttle",
    "lbtot",
    "tracked",
    "type",
    "rate",
    "rate_lim",
    "rate_max",
    "check_status",
    "check_code",
    "check_duration",
    "hrsp_1xx",
    "hrsp_2xx",
    "hrsp_3xx",
    "hrsp_4xx",
    "hrsp_5xx",
    "hrsp_other",
    "hanafail",
    "req_rate",
    "req_rate_max",
    "req_tot",
    "cli_abrt",
    "srv_abrt",
    "comp_in",
    "comp_out",
    "comp_byp",
    "comp_rsp",
    "lastsess",
    "last_chk",
    "last_agt",
    "qtime",
    "ctime",
    "rtime",
    "ttime",
    "agent_status",
    "agent_code",
    "agent_duration",
    "check_desc",
    "agent_desc",
    "check_rise",
    "check_fall",
    "check_health",
    "agent_rise",
    "agent_fall",
    "agent_health",
    "addr",
    "cookie",
    "mode",
    "algo",
    "conn_rate",
    "conn_rate_max",
    "conn_tot",
    "intercepted",
    "dcon",
    "dses",
    "wrew",
    "connect",
    "reuse",
    "cache_lookups",
    "cache_hits",
    "srv_icur",
    "src_ilim",
    "qtime_max",
    "ctime_max",
    "rtime_max",
    "ttime_max",
    "eint",
    "idle_conn_cur",
    "safe_conn_cur",
    "used_conn_cur",
    "need_conn_est",
    "uweight",
    "agg_server_status",
    "agg_server_check_status",
    "agg_check_status",
    "srid",
    "sess_other",
    "h1sess",
    "h2sess",
    "h3sess",
    "req_other",
    "h1req",
    "h2req",
    "h3req",
    "proto",
    "priv_idle_cur",
    "reqbin",
    "reqbout",
    "resbin",
    "resbout",
    "cache_hint_hits",
];

/// The names that HAProxy prints. (The manual calls some of them otherwise: `h1_sess`, `agg_server_status_check`.)
#[test]
fn the_columns_of_show_stat_are_those_of_haproxy() {
    assert_eq!(STAT.iter().map(|f| f.name).collect::<Vec<_>>(), DOC_9_1_FIELDS);
    // The numbers in the examples of the manual (9.2), and some of `stats-t.h`.
    for (pos, name) in [(0, "Name"), (6, "Pid"), (9, "Memmax_MB"), (19, "CumReq"), (50, "node"), (70, "Start_time_sec"), (84, "FipsMode")] {
        assert_eq!(INFO[pos].name, name);
    }
}

fn info(format: Format, opts: InfoOpts, set: &[(&'static str, &str)]) -> String {
    let mut info = Info::default();
    set.iter().for_each(|(name, value)| info.set(name, *value));
    info.set_fraction("Uptime_sec", 12.25);
    uniproxy_api::render_info(&info, &InfoOpts { format, ..opts })
}

/// Tools find a field by its name, its number, or its type: `stats_dump_info_fields` and the others.
#[test]
fn show_info_has_the_order_the_types_and_the_tags_of_haproxy() {
    let set = [("Memmax_bytes", "0"), ("node", "a"), ("ConnRate", "7"), ("Name", "UniProxy"), ("PoolUsed_bytes", "5000000000"), ("CumReq", "4294967297"), ("MaxSslConns", "3")];
    let plain = info(Format::Default, InfoOpts::default(), &set);
    assert_eq!(plain, "Name: UniProxy\nUptime_sec: 12\nCumReq: 1\nMaxSslConns: 3\nConnRate: 7\nnode: a\nMemmax_bytes: 0\nPoolUsed_bytes: 5000000000\n");
    assert_eq!(
        info(Format::Typed, InfoOpts::default(), &set),
        "0.Name.1:POSV:str:UniProxy\n8.Uptime_sec.1:MDPV:u32:12\n19.CumReq.1:MCPV:u32:1\n20.MaxSslConns.1:MMPV:u32:3\n26.ConnRate.1:MRPV:u32:7\n\
         50.node.1:COSV:str:a\n67.Memmax_bytes.1:CLPV:u32:0\n69.PoolUsed_bytes.1:MGPV:u64:5000000000\n"
    );
    let float = InfoOpts { float: true, desc: true, ..InfoOpts::default() };
    let typed = info(Format::Typed, float.clone(), &set[2..4]);
    assert!(typed.contains("\n8.Uptime_sec.1:MDPV:flt:12.25:\"How long ago this worker process was started (seconds)\"\n"), "{typed}");
    assert!(typed.contains("\n26.ConnRate.1:MRPV:flt:7:\"Number of front connections"), "{typed}");
    assert!(info(Format::Default, float, &set[3..4]).starts_with("Name: UniProxy:\"Product name\"\nUptime_sec: 12.25:\"How long"));
    assert_eq!(
        info(Format::Json, InfoOpts::default(), &set[3..4]),
        concat!(
            r#"[{"field":{"pos":0,"name":"Name"},"processNum":1,"tags":{"origin":"Product","nature":"Output","scope":"Service"},"value":{"type":"str","value":"UniProxy"}},"#,
            r#"{"field":{"pos":8,"name":"Uptime_sec"},"processNum":1,"tags":{"origin":"Metric","nature":"Duration","scope":"Process"},"value":{"type":"u32","value":12}}]"#,
            "\n"
        )
    );
}

fn row(kind: ProxyKind, set: &[(&'static str, &str)]) -> StatRow {
    let mut row = StatRow::new(kind);
    set.iter().for_each(|(name, value)| row.set(name, *value));
    row
}

fn stat(rows: &[StatRow], format: Format) -> String {
    uniproxy_api::render_stat(rows, format, false)
}

/// `stats_dump_csv_header` and `stats_dump_fields_csv`: a `-` ends the columns that every version has.
#[test]
fn the_csv_of_show_stat_is_that_of_haproxy() {
    let names: String = DOC_9_1_FIELDS.iter().map(|f| format!("{f},")).collect();
    assert_eq!(stat(&[], Format::Default), format!("# {names}-,\n"));
    let rows = [
        row(ProxyKind::Frontend, &[("pxname", "fe"), ("svname", "FRONTEND"), ("scur", "3")]),
        row(ProxyKind::Server, &[("pxname", "be"), ("svname", "s,1"), ("last_chk", "say \"hi\"\r\n"), ("addr", "a b ")]),
    ];
    let out = stat(&rows, Format::Default);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[1], format!("fe,FRONTEND,,,3{}-,", ",".repeat(119 - 4)));
    assert!(lines[2].starts_with("be,\"s,1\",,") && lines[2].contains(",\"say \"\"hi\"\"\",") && lines[2].contains(",a b,"), "{out}");
}

/// `stats_dump_fields_typed`: the object, the number and the name of the field, the process, the tags.
#[test]
fn the_typed_form_of_show_stat_is_that_of_haproxy() {
    let set = [("pxname", "be"), ("iid", "2"), ("sid", "4"), ("scur", "5"), ("stot", "6"), ("act", "1"), ("rate_max", "9"), ("lastsess", "-1")];
    let lines = "0.pxname.1:KNSV:str:be\n4.scur.1:MGPV:u32:5\n7.stot.1:MCPP:u64:6\n19.act.1:SGPV:u32:1\n27.iid.1:KGSV:u32:2\n28.sid.1:KGSV:u32:4\n35.rate_max.1:MMPV:u32:9\n55.lastsess.1:MAPP:s32:-1\n";
    let of = |object: &str| lines.lines().map(|l| format!("{object}.2.4.{l}\n")).collect::<String>();
    assert_eq!(stat(&[row(ProxyKind::Server, &set)], Format::Typed), of("S"));
    // Some are another thing for a backend.
    assert_eq!(stat(&[row(ProxyKind::Backend, &set)], Format::Typed), of("B").replace("SGPV", "MGPV").replace("MMPV", "MGPV"));
    let desc = uniproxy_api::render_stat(&[row(ProxyKind::Backend, &set[..1])], Format::Typed, true);
    assert_eq!(desc, "B.0.0.0.pxname.1:KNSV:str:be:\"Proxy name\"\n");
}

/// `show stat json`, as `stats-json.c` nests it: one list for each object.
#[test]
fn the_json_of_show_stat_is_that_of_haproxy() {
    let rows = [row(ProxyKind::Frontend, &[("pxname", "p"), ("iid", "3")]), row(ProxyKind::Backend, &[("bin", "7")])];
    assert_eq!(
        stat(&rows, Format::Json),
        concat!(
            r#"[[{"objType":"Frontend","proxyId":3,"id":0,"field":{"pos":0,"name":"pxname"},"processNum":1,"tags":{"origin":"Key","nature":"Name","scope":"Service"},"value":{"type":"str","value":"p"}},"#,
            r#"{"objType":"Frontend","proxyId":3,"id":0,"field":{"pos":27,"name":"iid"},"processNum":1,"tags":{"origin":"Key","nature":"Gauge","scope":"Service"},"value":{"type":"u32","value":3}}],"#,
            r#"[{"objType":"Backend","proxyId":0,"id":0,"field":{"pos":8,"name":"bin"},"processNum":1,"tags":{"origin":"Metric","nature":"Counter","scope":"Process"},"value":{"type":"u64","value":7}}]]"#,
            "\n"
        )
    );
    assert_eq!(stat(&[], Format::Json), "[]\n");
}
