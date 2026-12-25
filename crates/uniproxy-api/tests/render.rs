//! Output-format tests: the `show stat` CSV header must equal the field list of management.txt
//! 9.1, field order included, and `show info` keeps HAProxy's names and line format.

use uniproxy_api::{Format, Info, ProxyKind, STAT_FIELDS, StatRow, render_info, render_stat};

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
    "agg_server_status_check",
    "agg_check_status",
    "srid",
    "sess_other",
    "h1_sess",
    "h2_sess",
    "h3_sess",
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

#[test]
fn stat_fields_match_management_9_1_exactly() {
    assert_eq!(STAT_FIELDS.len(), 119);
    assert_eq!(STAT_FIELDS, DOC_9_1_FIELDS);
}

#[test]
fn csv_header_is_hash_then_names_each_followed_by_comma() {
    let header = render_stat(&[], Format::Default);
    let line = header.lines().next().unwrap();
    let expected: String = DOC_9_1_FIELDS.iter().map(|f| format!("{f},")).collect();
    assert_eq!(line, format!("# {expected}"));
}

#[test]
fn csv_row_is_emitted_in_header_order_with_empty_unknown_fields() {
    let mut row = StatRow::new(ProxyKind::Frontend);
    row.set("pxname", "fe");
    row.set("svname", "FRONTEND");
    row.set("scur", "3");
    let out = render_stat(&[row], Format::Default);
    let data = out.lines().nth(1).unwrap();
    let cells: Vec<&str> = data.strip_suffix(',').unwrap().split(',').collect();
    assert_eq!(cells.len(), 119);
    assert_eq!(cells[0], "fe");
    assert_eq!(cells[1], "FRONTEND");
    assert_eq!(cells[4], "3", "scur is field 4");
    assert_eq!(cells[5], "", "unset smax renders empty");
    assert!(data.ends_with(','));
}

#[test]
fn csv_quotes_values_with_commas_and_quotes() {
    let mut row = StatRow::new(ProxyKind::Server);
    row.set("pxname", "be");
    row.set("svname", "s,1");
    row.set("last_chk", "say \"hi\"");
    let out = render_stat(&[row], Format::Default);
    let data = out.lines().nth(1).unwrap();
    assert!(data.starts_with("be,\"s,1\","), "{data}");
    assert!(data.contains("\"say \"\"hi\"\"\""), "{data}");
}

#[test]
fn show_info_text_uses_name_colon_value_and_skips_unset_fields() {
    let mut info = Info::default();
    info.set("Version", "3.0-test");
    info.set("Name", "UniProxy");
    let out = render_info(&info, Format::Default);
    assert_eq!(out, "Name: UniProxy\nVersion: 3.0-test\n");
}

#[test]
fn show_info_text_follows_haproxy_field_order_not_insertion_order() {
    let mut info = Info::default();
    info.set("Pid", "42");
    info.set("Name", "UniProxy");
    let out = render_info(&info, Format::Default);
    assert_eq!(out, "Name: UniProxy\nPid: 42\n");
}

#[test]
fn show_info_typed_has_position_name_process_tags_type_value() {
    let mut info = Info::default();
    info.set("Name", "UniProxy");
    info.set("Nbproc", "1");
    let out = render_info(&info, Format::Typed);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("0.Name.1:"), "{}", lines[0]);
    assert!(lines[0].ends_with(":str:UniProxy"), "{}", lines[0]);
    assert!(lines[1].starts_with("4.Nbproc.1:"), "{}", lines[1]);
    assert!(lines[1].ends_with(":u32:1"), "{}", lines[1]);
}

#[test]
fn show_info_json_is_a_list_of_field_objects() {
    let mut info = Info::default();
    info.set("Name", "UniProxy");
    info.set("Pid", "42");
    let out = render_info(&info, Format::Json);
    assert!(out.starts_with('['), "{out}");
    assert!(
        out.contains("\"field\":{\"pos\":0,\"name\":\"Name\"}"),
        "{out}"
    );
    assert!(
        out.contains("\"value\":{\"type\":\"str\",\"value\":\"UniProxy\"}"),
        "{out}"
    );
    assert!(
        out.contains("\"value\":{\"type\":\"u32\",\"value\":42}"),
        "{out}"
    );
}

#[test]
fn show_stat_typed_line_has_five_part_object_column() {
    let mut row = StatRow::new(ProxyKind::Backend);
    row.set("pxname", "be");
    row.set("svname", "BACKEND");
    row.set("iid", "2");
    row.set("scur", "5");
    let out = render_stat(&[row], Format::Typed);
    assert!(out.lines().any(|l| l.starts_with("B.2.0.0.1:")), "{out}");
    assert!(
        out.lines()
            .any(|l| l.starts_with("B.2.0.4.1:") && l.ends_with(":u32:5")),
        "{out}"
    );
}

/// `show stat json`, as `stats-json.c` nests it: one list for each object.
#[test]
fn show_stat_json_is_a_list_of_objects_that_are_lists_of_fields() {
    let row = |kind, name: &str| {
        let mut r = StatRow::new(kind);
        r.set("pxname", "p");
        r.set("svname", name);
        r
    };
    let out = render_stat(&[row(ProxyKind::Frontend, "FRONTEND"), row(ProxyKind::Backend, "BACKEND")], Format::Json);
    assert!(out.starts_with("[[{\"objType\":\"Frontend\""), "{out}");
    assert!(out.contains("}],[{\"objType\":\"Backend\""), "{out}");
    assert!(out.ends_with("}]]\n"), "{out}");
    assert_eq!(render_stat(&[], Format::Json), "[]\n");
}
