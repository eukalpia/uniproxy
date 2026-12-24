//! `show quic`: what the command means, and how its connections are written.

use std::time::Duration;

use uniproxy_api::{
    Backend, Command, Info, Level, QuicFilter, QuicFormat, QuicQuery, QuicRequest, QuicRow, ServerState,
    Session, SessionRow, SessionRows, StatRow, execute, parse_line,
};

fn one(line: &str) -> Command {
    let mut cmds = parse_line(line).unwrap_or_else(|e| panic!("{line:?} failed: {e}"));
    assert_eq!(cmds.len(), 1, "{line:?} should give one command: {cmds:?}");
    cmds.remove(0)
}

fn error_of(line: &str) -> String {
    match one(line) {
        Command::Invalid { message } => message,
        other => panic!("{line:?} should be refused: {other:?}"),
    }
}

fn query(format: QuicFormat, filter: QuicFilter) -> Command {
    Command::ShowQuic(QuicQuery { format, filter })
}

#[test]
fn the_format_and_the_filter_are_read_as_haproxy_reads_them() {
    assert_eq!(one("show quic"), query(QuicFormat::Default, QuicFilter::Default));
    assert_eq!(one("show quic oneline"), query(QuicFormat::Oneline, QuicFilter::Default));
    assert_eq!(one("show quic stream all"), query(QuicFormat::Stream, QuicFilter::All));
    assert_eq!(one("show quic full clo"), query(QuicFormat::Levels(0b11111), QuicFilter::Closing));
    assert_eq!(one("show quic tp,cc"), query(QuicFormat::Levels(0b01001), QuicFilter::Default));
    assert_eq!(one("show quic mux be"), query(QuicFormat::Levels(0b10000), QuicFilter::Backend));
    assert_eq!(one("show quic 0x1a"), query(QuicFormat::Levels(0b11111), QuicFilter::Id(0x1a)));
    assert_eq!(one("show quic oneline 0x1a"), query(QuicFormat::Oneline, QuicFilter::Id(0x1a)));
    assert_eq!(one("show quic help"), Command::ShowQuicHelp);
    assert_eq!(one("show quic help all"), Command::ShowQuicHelp);
}

#[test]
fn a_wrong_argument_is_refused_with_haproxy_words() {
    let refused = [
        ("show quic foo", "Invalid argument, use 'help' for more options."),
        ("show quic all oneline", "Invalid argument, use 'help' for more options."),
        ("show quic tp,foo", "Invalid field, use 'help' for more options."),
        ("show quic foo,tp", "Invalid field, use 'help' for more options."),
        ("show quic 0xzz", "Invalid quic_conn pointer."),
    ];
    for (line, text) in refused {
        assert_eq!(error_of(line), format!("{text}\n"), "{line}");
    }
}

fn row(id: u64, requests: Vec<QuicRequest>) -> SessionRow {
    SessionRow {
        id,
        proto: "udp_quic",
        client: "192.0.2.9:5000".into(),
        frontend: "https".into(),
        server: None,
        age: Duration::from_secs(63),
        requests: requests.len() as u32,
        quic: Some(QuicRow {
            state: "ESTAB",
            local: "203.0.113.1:443".into(),
            rtt: Duration::from_micros(12_500),
            min_rtt: Duration::from_micros(9_000),
            cwnd: 24_000,
            mtu: 1_350,
            sent_packets: 40,
            lost_packets: 2,
            lost_bytes: 2_700,
            congestion_events: 1,
            glitches: 0,
            requests,
        }),
    }
}

fn show(line: &str, rows: Vec<SessionRow>, count: usize) -> String {
    let mut be = Mock { rows: SessionRows { rows, count } };
    let mut session = Session::new(Level::Operator);
    execute(&one(line), &mut session, &mut be).text
}

fn request(stream: u64, age: Option<Duration>) -> QuicRequest {
    QuicRequest { stream, age }
}

#[test]
fn oneline_keeps_the_legend_and_writes_what_the_library_does_not_tell_as_dashes() {
    let text = show("show quic", vec![row(0x1a, vec![])], 1);
    let legend = "# conn/frontend                     state   in_flight infl_p lost_p         Local Address           Foreign Address      local & remote CIDs\n";
    let line = "0x1a/https                          ESTAB           -      -      2   203.0.113.1:443        192.0.2.9:5000         - -\n";
    assert_eq!(text, format!("{legend}{line}"));
}

#[test]
fn oneline_says_how_many_connections_there_are_when_it_cuts_them_short() {
    let text = show("show quic all", vec![row(1, vec![])], 3);
    assert!(text.ends_with("# 1 of 3: the oldest\n"), "{text}");
}

#[test]
fn a_connection_asked_for_by_its_id_is_shown_in_full() {
    let text = show("show quic 0x1a", vec![row(0x1a, vec![request(0, Some(Duration::from_secs(3)))])], 1);
    let expected = "* 0x1a: frontend=https age=1m3s
  st=opened
  local_addr=203.0.113.1:443 foreign_addr=192.0.2.9:5000
  srtt=12500us rttmin=9000us cwnd=24000 mtu=1350 sentpkts=40 lostpkts=2 lostbytes=2700 congestion=1
  requests=1 glitches=0

";
    assert_eq!(text, expected);
}

#[test]
fn levels_name_the_sections_and_a_section_nothing_is_known_of_prints_nothing() {
    let text = show("show quic tp,pktns,mux", vec![row(0x1a, vec![])], 1);
    assert_eq!(text, "* 0x1a: frontend=https age=1m3s\n  st=opened\n  requests=0 glitches=0\n\n");
    let text = show("show quic tp", vec![row(0x1a, vec![])], 1);
    assert_eq!(text, "* 0x1a: frontend=https age=1m3s\n  st=opened\n\n");
}

#[test]
fn stream_writes_one_line_per_request_and_says_when_the_age_is_not_known() {
    let rows = vec![row(0x1a, vec![request(0, Some(Duration::from_secs(5))), request(4, None)]), row(0x2b, vec![])];
    assert_eq!(show("show quic stream", rows, 2), "0x1a.0000: age=5s\n0x1a.0004: age=-\n");
}

#[test]
fn stream_stops_at_a_thousand_lines_and_counts_the_rest() {
    let many: Vec<QuicRequest> = (0..1002).map(|i| request(i * 4, None)).collect();
    let text = show("show quic stream", vec![row(0x1a, many)], 1);
    assert_eq!(text.lines().count(), 1001);
    assert!(text.ends_with("# 2 more requests not shown\n"), "{text}");
}

#[test]
fn help_says_what_the_formats_and_filters_are() {
    let text = show("show quic help", vec![], 0);
    assert!(text.starts_with("Usage: show quic [help|<format>] [<filter>]\n"), "{text}");
    assert!(text.contains("  <id>       dump only the connection matching this identifier (0x...)\n"), "{text}");
}

#[test]
fn a_user_is_refused_and_a_backend_has_no_quic_to_list() {
    let mut be = Mock { rows: SessionRows::default() };
    let mut user = Session::new(Level::User);
    assert_eq!(execute(&one("show quic"), &mut user, &mut be).text, "Permission denied\n");
    assert_eq!(show("show quic be", vec![], 0), LEGEND_ONLY);
}

const LEGEND_ONLY: &str = "# conn/frontend                     state   in_flight infl_p lost_p         Local Address           Foreign Address      local & remote CIDs\n";

/// A backend that has only the connections it is given.
struct Mock {
    rows: SessionRows,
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
    fn server(&mut self, _: &str, _: &str) -> Option<&mut dyn uniproxy_api::ServerControl> {
        None
    }
    fn frontend(&mut self, _: &str) -> Option<&mut dyn uniproxy_api::FrontendControl> {
        None
    }
    fn quic_conns(&self, query: &QuicQuery, _: usize) -> Result<SessionRows, String> {
        Ok(if query.filter == QuicFilter::Backend { SessionRows::default() } else { self.rows.clone() })
    }
}
