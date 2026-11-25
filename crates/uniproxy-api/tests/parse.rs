//! Parser tests: every command named in the runtime API design, `;` separation, backslash
//! escaping (management.txt 9.3), payload markers and the hardening limits.

use uniproxy_api::{
    AdminState, Command, CounterScope, DataFilter, Format, FrontendCmd, HealthState, Level, MapCmd,
    MapKind, ParseError, PromptMode, RateLimit, ServerCmd, ServerRef, StatTarget, Weight,
    parse_line, parse_line_with_payload, payload_pattern,
};

fn one(line: &str) -> Command {
    let mut cmds = parse_line(line).unwrap_or_else(|e| panic!("{line:?} failed: {e}"));
    assert_eq!(cmds.len(), 1, "{line:?} should give one command: {cmds:?}");
    cmds.remove(0)
}

fn server(be: &str, srv: &str) -> ServerRef {
    ServerRef {
        backend: be.into(),
        server: srv.into(),
    }
}

// --- session commands -----------------------------------------------------------------------

#[test]
fn session_commands() {
    assert_eq!(one("help"), Command::Help(None));
    assert_eq!(
        one("help show info"),
        Command::Help(Some("show info".into()))
    );
    assert_eq!(one("quit"), Command::Quit);
    assert_eq!(one("prompt"), Command::Prompt(None));
    assert_eq!(
        one("prompt i"),
        Command::Prompt(Some(PromptMode::Interactive))
    );
    assert_eq!(
        one("prompt n"),
        Command::Prompt(Some(PromptMode::NonInteractive))
    );
    assert_eq!(one("prompt p"), Command::Prompt(Some(PromptMode::Prompt)));
    assert_eq!(
        one("prompt timed"),
        Command::Prompt(Some(PromptMode::Timed))
    );
    assert_eq!(one("echo hello world"), Command::Echo("hello world".into()));
    assert_eq!(one("expert-mode on"), Command::ExpertMode(Some(true)));
    assert_eq!(one("expert-mode off"), Command::ExpertMode(Some(false)));
    assert_eq!(
        one("experimental-mode on"),
        Command::ExperimentalMode(Some(true))
    );
    assert_eq!(one("operator"), Command::SetLevel(Level::Operator));
    assert_eq!(one("user"), Command::SetLevel(Level::User));
    assert_eq!(one("show cli level"), Command::ShowCliLevel);
}

// --- show commands ---------------------------------------------------------------------------

#[test]
fn show_info_forms() {
    let Command::ShowInfo(o) = one("show info") else {
        panic!()
    };
    assert_eq!(o.format, Format::Default);
    let Command::ShowInfo(o) = one("show info typed") else {
        panic!()
    };
    assert_eq!(o.format, Format::Typed);
    let Command::ShowInfo(o) = one("show info json float") else {
        panic!()
    };
    assert_eq!(o.format, Format::Json);
    assert!(o.float);
}

#[test]
fn show_stat_forms() {
    let Command::ShowStat(o) = one("show stat") else {
        panic!()
    };
    assert_eq!(o.format, Format::Default);
    assert_eq!(o.target, None);

    let Command::ShowStat(o) = one("show stat json") else {
        panic!()
    };
    assert_eq!(o.format, Format::Json);

    let Command::ShowStat(o) = one("show stat typed") else {
        panic!()
    };
    assert_eq!(o.format, Format::Typed);

    let Command::ShowStat(o) = one("show stat -1 -1 -1") else {
        panic!()
    };
    assert_eq!(
        o.target,
        Some(StatTarget {
            proxy: "-1".into(),
            kind_mask: -1,
            sid: -1
        })
    );

    let Command::ShowStat(o) = one("show stat www 7 3 typed") else {
        panic!()
    };
    assert_eq!(
        o.target,
        Some(StatTarget {
            proxy: "www".into(),
            kind_mask: 7,
            sid: 3
        })
    );
    assert_eq!(o.format, Format::Typed);

    let Command::ShowStat(o) = one("show stat domain resolvers") else {
        panic!()
    };
    assert_eq!(o.domain.as_deref(), Some("resolvers"));

    let Command::ShowStat(o) = one("show stat up no-maint") else {
        panic!()
    };
    assert!(o.up && o.no_maint);
}

#[test]
fn show_stat_rejects_bad_arguments() {
    let cmds = parse_line("show stat www x 1").unwrap();
    assert!(matches!(cmds[0], Command::Invalid { .. }), "{cmds:?}");
}

#[test]
fn show_servers_state_and_backend() {
    assert_eq!(
        one("show servers state"),
        Command::ShowServersState { backend: None }
    );
    assert_eq!(
        one("show servers state be1"),
        Command::ShowServersState {
            backend: Some("be1".into())
        }
    );
    assert_eq!(one("show backend"), Command::ShowBackend);
    assert_eq!(one("show sess"), Command::ShowSess { args: vec![] });
}

#[test]
fn show_table_forms() {
    let Command::ShowTable(t) = one("show table") else {
        panic!()
    };
    assert_eq!(t.name, None);

    let Command::ShowTable(t) = one("show table tbl") else {
        panic!()
    };
    assert_eq!(t.name.as_deref(), Some("tbl"));
    assert!(t.filters.is_empty() && t.key.is_none());

    let Command::ShowTable(t) = one("show table tbl data.conn_cnt gt 10 key 10.0.0.1") else {
        panic!()
    };
    assert_eq!(
        t.filters,
        vec![DataFilter {
            data_type: "conn_cnt".into(),
            op: "gt".into(),
            value: "10".into()
        }]
    );
    assert_eq!(t.key.as_deref(), Some("10.0.0.1"));

    let Command::ShowTable(t) = one("show table tbl key abc") else {
        panic!()
    };
    assert_eq!(t.key.as_deref(), Some("abc"));
}

#[test]
fn show_table_rejects_unknown_operator() {
    let cmds = parse_line("show table tbl data.conn_cnt zz 10").unwrap();
    assert!(matches!(cmds[0], Command::Invalid { .. }));
}

#[test]
fn show_map_and_acl() {
    assert_eq!(
        one("show map"),
        Command::Map(MapCmd::Show {
            kind: MapKind::Map,
            version: None,
            name: None
        })
    );
    assert_eq!(
        one("show map @2 /etc/m.map"),
        Command::Map(MapCmd::Show {
            kind: MapKind::Map,
            version: Some("2".into()),
            name: Some("/etc/m.map".into())
        })
    );
    assert_eq!(
        one("show acl #3"),
        Command::Map(MapCmd::Show {
            kind: MapKind::Acl,
            version: None,
            name: Some("#3".into())
        })
    );
}

#[test]
fn show_errors_events_activity_threads_pools_are_unsupported_not_errors() {
    for (line, name) in [
        ("show errors", "show errors"),
        ("show events", "show events"),
        ("show pools", "show pools"),
    ] {
        assert_eq!(
            one(line),
            Command::Unsupported { name: name.into() },
            "{line}"
        );
    }
}

#[test]
fn show_activity_and_threads_parse() {
    assert_eq!(one("show activity"), Command::ShowActivity { thread: None });
    assert_eq!(one("show activity -1"), Command::ShowActivity { thread: Some(-1) });
    assert_eq!(one("show activity 0"), Command::ShowActivity { thread: Some(0) });
    assert_eq!(one("show threads"), Command::ShowThreads);
    assert!(matches!(one("show activity x"), Command::Invalid { .. }));
}

#[test]
fn show_ssl_commands() {
    assert_eq!(one("show ssl cert"), Command::ShowSslCert { file: None });
    assert_eq!(
        one("show ssl cert /etc/a.pem"),
        Command::ShowSslCert {
            file: Some("/etc/a.pem".into())
        }
    );
    assert_eq!(
        one("show ssl crt-list"),
        Command::ShowSslCrtList {
            file: None,
            names_only: false
        }
    );
    assert_eq!(
        one("show ssl crt-list -n list.txt"),
        Command::ShowSslCrtList {
            file: Some("list.txt".into()),
            names_only: true
        }
    );
}

// --- clear / set / add / del ------------------------------------------------------------------

#[test]
fn clear_counters_forms() {
    assert_eq!(
        one("clear counters"),
        Command::ClearCounters(CounterScope::Default)
    );
    assert_eq!(
        one("clear counters all"),
        Command::ClearCounters(CounterScope::All)
    );
    assert_eq!(
        one("clear counters server be/srv1 force"),
        Command::ClearCounters(CounterScope::Server {
            server: server("be", "srv1"),
            force: true
        })
    );
}

#[test]
fn clear_and_set_table() {
    let Command::ClearTable { name, key, .. } = one("clear table tbl key 1.2.3.4") else {
        panic!()
    };
    assert_eq!((name.as_str(), key.as_deref()), ("tbl", Some("1.2.3.4")));

    assert_eq!(
        one("set table tbl key 1.2.3.4 data.conn_cnt 7 data.http_req_rate 3"),
        Command::SetTable {
            name: "tbl".into(),
            key: "1.2.3.4".into(),
            data: vec![
                ("conn_cnt".into(), "7".into()),
                ("http_req_rate".into(), "3".into())
            ],
        }
    );
}

#[test]
fn add_del_set_clear_map_and_acl() {
    assert_eq!(
        one("add map m1 k1 v1"),
        Command::Map(MapCmd::Add {
            kind: MapKind::Map,
            version: None,
            name: "m1".into(),
            key: "k1".into(),
            value: "v1".into(),
        })
    );
    assert_eq!(
        one("add acl a1 10.0.0.0/8"),
        Command::Map(MapCmd::Add {
            kind: MapKind::Acl,
            version: None,
            name: "a1".into(),
            key: "10.0.0.0/8".into(),
            value: String::new(),
        })
    );
    assert_eq!(
        one("del map m1 k1"),
        Command::Map(MapCmd::Del {
            kind: MapKind::Map,
            name: "m1".into(),
            key: "k1".into()
        })
    );
    assert_eq!(
        one("del acl a1 10.0.0.0/8"),
        Command::Map(MapCmd::Del {
            kind: MapKind::Acl,
            name: "a1".into(),
            key: "10.0.0.0/8".into()
        })
    );
    assert_eq!(
        one("set map m1 k1 v2"),
        Command::Map(MapCmd::Set {
            kind: MapKind::Map,
            name: "m1".into(),
            key: "k1".into(),
            value: "v2".into()
        })
    );
    assert_eq!(
        one("clear map m1"),
        Command::Map(MapCmd::Clear {
            kind: MapKind::Map,
            version: None,
            name: "m1".into()
        })
    );
    assert_eq!(
        one("clear acl @1 a1"),
        Command::Map(MapCmd::Clear {
            kind: MapKind::Acl,
            version: Some("1".into()),
            name: "a1".into()
        })
    );
    assert_eq!(
        one("get map m1 k1"),
        Command::Map(MapCmd::Get {
            kind: MapKind::Map,
            name: "m1".into(),
            value: "k1".into()
        })
    );
    assert_eq!(
        one("get acl a1 10.1.1.1"),
        Command::Map(MapCmd::Get {
            kind: MapKind::Acl,
            name: "a1".into(),
            value: "10.1.1.1".into()
        })
    );
}

// --- server and frontend control ---------------------------------------------------------------

#[test]
fn disable_enable_server() {
    assert_eq!(
        one("disable server be/srv"),
        Command::Server(ServerCmd::State {
            target: server("be", "srv"),
            state: AdminState::Maint
        })
    );
    assert_eq!(
        one("enable server be/srv"),
        Command::Server(ServerCmd::State {
            target: server("be", "srv"),
            state: AdminState::Ready
        })
    );
}

#[test]
fn server_target_must_have_slash() {
    let cmds = parse_line("disable server nosep").unwrap();
    assert!(
        matches!(&cmds[0], Command::Invalid { message } if message == "Require 'backend/server'.\n"),
        "{cmds:?}"
    );
}

#[test]
fn set_server_state_and_health() {
    assert_eq!(
        one("set server be/srv state drain"),
        Command::Server(ServerCmd::State {
            target: server("be", "srv"),
            state: AdminState::Drain
        })
    );
    assert_eq!(
        one("set server be/srv health stopping"),
        Command::Server(ServerCmd::Health {
            target: server("be", "srv"),
            state: HealthState::Stopping
        })
    );
    assert_eq!(
        one("set server be/srv agent up"),
        Command::Server(ServerCmd::Agent {
            target: server("be", "srv"),
            up: true
        })
    );
    let cmds = parse_line("set server be/srv state paused").unwrap();
    assert!(matches!(cmds[0], Command::Invalid { .. }));
}

#[test]
fn set_server_weight_forms() {
    assert_eq!(
        one("set server be/srv weight 50"),
        Command::Server(ServerCmd::Weight {
            target: server("be", "srv"),
            weight: Weight::Absolute(50)
        })
    );
    assert_eq!(
        one("set server be/srv weight 150%"),
        Command::Server(ServerCmd::Weight {
            target: server("be", "srv"),
            weight: Weight::Percent(150)
        })
    );
    assert_eq!(
        one("set weight be/srv 3"),
        Command::Server(ServerCmd::Weight {
            target: server("be", "srv"),
            weight: Weight::Absolute(3)
        })
    );
    assert_eq!(
        one("get weight be/srv"),
        Command::Server(ServerCmd::GetWeight {
            target: server("be", "srv")
        })
    );
}

#[test]
fn weight_validation_matches_haproxy_messages() {
    let msg = |line: &str| match &parse_line(line).unwrap()[0] {
        Command::Invalid { message } => message.clone(),
        other => panic!("{line}: {other:?}"),
    };
    assert_eq!(
        msg("set server b/s weight 257"),
        "Absolute weight can only be between 0 and 256 inclusive.\n"
    );
    assert_eq!(
        msg("set server b/s weight -1"),
        "Absolute weight can only be between 0 and 256 inclusive.\n"
    );
    assert_eq!(
        msg("set server b/s weight -5%"),
        "Relative weight must be positive.\n"
    );
    assert_eq!(
        msg("set server b/s weight 5x"),
        "Trailing garbage in weight string\n"
    );
    assert_eq!(
        msg("set server b/s weight x"),
        "Empty weight string empty or preceded by garbage\n"
    );
}

#[test]
fn set_server_addr_maxconn_and_checks() {
    assert_eq!(
        one("set server be/srv addr 10.0.0.9 port 8080"),
        Command::Server(ServerCmd::Addr {
            target: server("be", "srv"),
            addr: "10.0.0.9".into(),
            port: Some(8080)
        })
    );
    assert_eq!(
        one("set server be/srv addr ::1"),
        Command::Server(ServerCmd::Addr {
            target: server("be", "srv"),
            addr: "::1".into(),
            port: None
        })
    );
    assert_eq!(
        one("set maxconn server be/srv 100"),
        Command::Server(ServerCmd::Maxconn {
            target: server("be", "srv"),
            value: 100
        })
    );
    assert_eq!(
        one("disable health be/srv"),
        Command::Server(ServerCmd::HealthCheck {
            target: server("be", "srv"),
            enabled: false
        })
    );
    assert_eq!(
        one("enable agent be/srv"),
        Command::Server(ServerCmd::AgentCheck {
            target: server("be", "srv"),
            enabled: true
        })
    );
    assert_eq!(
        one("shutdown sessions server be/srv"),
        Command::Server(ServerCmd::ShutdownSessions {
            target: server("be", "srv")
        })
    );
}

#[test]
fn frontend_and_global_commands() {
    assert_eq!(
        one("disable frontend fe1"),
        Command::Frontend(FrontendCmd::Disable("fe1".into()))
    );
    assert_eq!(
        one("enable frontend fe1"),
        Command::Frontend(FrontendCmd::Enable("fe1".into()))
    );
    assert_eq!(
        one("shutdown frontend fe1"),
        Command::Frontend(FrontendCmd::Shutdown("fe1".into()))
    );
    assert_eq!(
        one("set maxconn frontend fe1 500"),
        Command::Frontend(FrontendCmd::Maxconn {
            name: "fe1".into(),
            value: 500
        })
    );
    assert_eq!(one("set maxconn global 4000"), Command::MaxconnGlobal(4000));
    assert_eq!(
        one("set rate-limit sessions global 100"),
        Command::RateLimit {
            setting: RateLimit::SessionsGlobal,
            value: 100
        }
    );
    assert_eq!(
        one("shutdown session 0x55"),
        Command::ShutdownSession { id: "0x55".into() }
    );
}

#[test]
fn ssl_cert_commands_and_payload() {
    assert_eq!(
        one("commit ssl cert a.pem"),
        Command::CommitSslCert {
            file: "a.pem".into()
        }
    );
    assert_eq!(
        one("abort ssl cert a.pem"),
        Command::AbortSslCert {
            file: "a.pem".into()
        }
    );
    assert_eq!(
        parse_line_with_payload("set ssl cert a.pem <<", Some("PEM DATA\n")).unwrap(),
        vec![Command::SetSslCert {
            file: "a.pem".into(),
            payload: "PEM DATA\n".into()
        }]
    );
    assert_eq!(payload_pattern("set ssl cert a.pem <<"), Some(""));
    assert_eq!(payload_pattern("set ssl cert a.pem <<%EOF%"), Some("%EOF%"));
    assert_eq!(payload_pattern("show info"), None);
    assert_eq!(
        parse_line("set ssl cert a.pem <<"),
        Err(ParseError::PayloadRequired)
    );
}

// --- documented-but-unimplemented and unknown ------------------------------------------------

#[test]
fn other_documented_commands_parse_to_unsupported() {
    assert_eq!(
        one("show env"),
        Command::Unsupported {
            name: "show env".into()
        }
    );
    assert_eq!(
        one("dump stats-file"),
        Command::Unsupported {
            name: "dump stats-file".into()
        }
    );
    assert_eq!(
        one("set anon on"),
        Command::Unsupported {
            name: "set anon".into()
        }
    );
    assert_eq!(
        one("acme status"),
        Command::Unsupported {
            name: "acme status".into()
        }
    );
    assert_eq!(
        one("set server be/srv agent-addr 1.2.3.4"),
        Command::Unsupported {
            name: "set server agent-addr".into()
        }
    );
}

#[test]
fn unknown_words_are_unknown_commands() {
    assert_eq!(
        one("frobnicate now"),
        Command::Unknown {
            words: vec!["frobnicate".into(), "now".into()]
        }
    );
}

// --- separators, escapes, whitespace -----------------------------------------------------------

#[test]
fn semicolon_separates_commands() {
    let cmds = parse_line("show info;show stat;show table").unwrap();
    assert_eq!(cmds.len(), 3);
    assert!(matches!(cmds[0], Command::ShowInfo(_)));
    assert!(matches!(cmds[1], Command::ShowStat(_)));
    assert!(matches!(cmds[2], Command::ShowTable(_)));
}

#[test]
fn empty_commands_are_skipped() {
    assert_eq!(parse_line("").unwrap(), vec![]);
    assert_eq!(parse_line("   ").unwrap(), vec![]);
    assert_eq!(parse_line(";;show info;;").unwrap().len(), 1);
}

#[test]
fn escaped_semicolon_is_part_of_a_word() {
    assert_eq!(one(r"echo a\;b"), Command::Echo("a;b".into()));
    assert_eq!(parse_line(r"echo a\;b;quit").unwrap().len(), 2);
}

#[test]
fn escaped_space_and_backslash() {
    assert_eq!(one(r"echo a\ b"), Command::Echo("a b".into()));
    assert_eq!(one(r"echo a\\b"), Command::Echo(r"a\b".into()));
    assert_eq!(one(r"echo a\x"), Command::Echo("ax".into()));
}

#[test]
fn tabs_and_repeated_spaces_separate_words() {
    assert_eq!(
        one("show\t info"),
        Command::ShowInfo(match one("show info") {
            Command::ShowInfo(o) => o,
            _ => unreachable!(),
        })
    );
}

#[test]
fn double_quotes_are_not_special() {
    // management.txt documents only backslash escaping; quotes stay literal.
    assert_eq!(one(r#"echo "a b""#), Command::Echo(r#""a b""#.into()));
}

#[test]
fn newline_inside_a_line_is_rejected() {
    assert_eq!(
        parse_line("show info\nshow stat"),
        Err(ParseError::NewlineInLine)
    );
}

// --- hardening limits --------------------------------------------------------------------------

#[test]
fn line_length_is_bounded() {
    let long = format!("echo {}", "a".repeat(64 * 1024));
    assert!(matches!(
        parse_line(&long),
        Err(ParseError::LineTooLong { .. })
    ));
    let ok = format!("echo {}", "a".repeat(64 * 1024 - 5));
    assert!(parse_line(&ok).is_ok());
}

#[test]
fn at_most_256_commands_per_line() {
    let line = vec!["quit"; 256].join(";");
    assert_eq!(parse_line(&line).unwrap().len(), 256);
    let line = vec!["quit"; 257].join(";");
    assert_eq!(
        parse_line(&line),
        Err(ParseError::TooManyCommands { max: 256 })
    );
}

#[test]
fn at_most_64_arguments_per_command() {
    let ok = format!("echo {}", vec!["x"; 63].join(" "));
    assert!(parse_line(&ok).is_ok());
    let line = format!("echo {}", vec!["x"; 80].join(" "));
    let cmds = parse_line(&line).unwrap();
    assert!(matches!(&cmds[0], Command::Invalid { message }
        if message == "Too many arguments. Commands must have at most 64 arguments.\n"));
}

#[test]
fn parse_error_display_is_haproxy_style() {
    assert_eq!(
        ParseError::TooManyCommands { max: 256 }.to_string(),
        "Too many commands on one line: at most 256 are accepted.\n"
    );
}

#[test]
fn level_names_round_trip() {
    assert_eq!(Level::parse("admin"), Some(Level::Admin));
    assert_eq!(Level::parse("operator"), Some(Level::Operator));
    assert_eq!(Level::parse("user"), Some(Level::User));
    assert_eq!(Level::parse("root"), None);
    assert!(Level::User < Level::Operator && Level::Operator < Level::Admin);
}

#[test]
fn prompt_is_only_recorded_not_a_permission_change() {
    assert_eq!(one("prompt p"), Command::Prompt(Some(PromptMode::Prompt)));
}
