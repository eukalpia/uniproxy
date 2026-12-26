//! `show vrrp`: the state that the master process leaves for its workers, and how it is written.

use uniproxy_api::vrrp::{VrrpSection, VrrpState, prometheus, show};
use uniproxy_api::{Backend, Command, FrontendControl, Info, Level, ServerControl, ServerState, Session, StatRow, execute, parse_line};

fn state() -> VrrpState {
    let web = VrrpSection {
        name: "web".into(),
        interface: "eth0".into(),
        id: 51,
        priority: 150,
        addresses: vec!["10.0.0.100/24".into(), "10.0.0.101/24".into()],
        phase: "master".into(),
        why: "nothing was heard of another one for 3.6 s".into(),
        since: 1000,
        master: None,
        taken: 1,
        sent: 73,
        received: 2,
        refused: 3,
    };
    let api = VrrpSection { name: "api".into(), id: 52, phase: "backup".into(), why: "a=b".into(), master: Some(("10.0.0.2".into(), 200)), addresses: vec!["10.0.0.102/24".into()], taken: 0, ..web.clone() };
    VrrpState { sections: vec![web, api] }
}

struct Proxy;

impl Backend for Proxy {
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
    fn vrrp(&self) -> VrrpState {
        state()
    }
}

fn answer(line: &str) -> String {
    let command = parse_line(line).unwrap().remove(0);
    execute(&command, &mut Session::new(Level::User), &mut Proxy).text
}

#[test]
fn the_command_shows_all_sections_or_one() {
    let all = answer("show vrrp");
    assert!(all.starts_with("web: state=master ") && all.contains("\napi: state=backup "), "{all}");
    let one = answer("show vrrp api");
    assert!(one.starts_with("api: ") && !one.contains("web"), "{one}");
    assert_eq!(answer("show vrrp nope"), "No such vrrp section\n");
    assert!(matches!(parse_line("show vrrp a b").unwrap()[0], Command::Invalid { .. }));
}

#[test]
fn a_section_is_written_with_its_reason() {
    let text = show(&state(), None, 1073).unwrap();
    let wanted = "web: state=master priority=150 interface=eth0 id=51 since=73s taken=1 sent=73 received=2 refused=3\n  addresses: 10.0.0.100/24, 10.0.0.101/24\n  reason: nothing was heard of another one for 3.6 s\n\
                  api: state=backup priority=150 interface=eth0 id=52 since=73s taken=0 sent=73 received=2 refused=3\n  addresses: 10.0.0.102/24\n  master: 10.0.0.2 priority=200\n  reason: a=b\n";
    assert_eq!(text, wanted);
    assert_eq!(show(&VrrpState::default(), None, 0).as_deref(), Some(""));
    // A clock that was put back.
    assert!(show(&state(), None, 0).unwrap().contains("since=0s"));
}

#[test]
fn the_text_for_the_workers_is_read_as_it_was_written() {
    let state = state();
    assert_eq!(VrrpState::from_text(&state.to_text()), state);
    let mut odd = state.clone();
    odd.sections[0].why = "two\nlines\tand a tab".into();
    let read = VrrpState::from_text(&odd.to_text());
    assert_eq!((read.sections.len(), read.sections[0].why.as_str()), (2, "two lines and a tab"));
}

#[test]
fn a_text_of_another_version_does_no_harm() {
    let read = VrrpState::from_text("name=web\tcolour=red\tphase=master\tid=700\tpriority=\n\nrubbish\ncolour=blue\n");
    assert_eq!(read.sections, [VrrpSection { name: "web".into(), phase: "master".into(), ..VrrpSection::default() }]);
    assert_eq!(VrrpState::from_text(""), VrrpState::default());
}

#[test]
fn the_metrics_have_one_state_for_each_section() {
    let mut out = String::new();
    prometheus(&state(), &mut out);
    let labels = "section=\"api\",interface=\"eth0\",id=\"52\"";
    for line in [
        "# TYPE uniproxy_vrrp_state gauge".to_owned(),
        "uniproxy_vrrp_state{section=\"web\",interface=\"eth0\",id=\"51\",state=\"master\"} 1".to_owned(),
        format!("uniproxy_vrrp_state{{{labels},state=\"master\"}} 0"),
        format!("uniproxy_vrrp_state{{{labels},state=\"backup\"}} 1"),
        format!("uniproxy_vrrp_state{{{labels},state=\"initialize\"}} 0"),
        "# TYPE uniproxy_vrrp_takeovers_total counter".to_owned(),
        format!("uniproxy_vrrp_packets_refused_total{{{labels}}} 3"),
    ] {
        assert!(out.lines().any(|l| l == line), "{line} is not in\n{out}");
    }
    // The system lets an interface have nearly any name.
    let mut odd = state();
    odd.sections[0].interface = r#"a"b\c"#.into();
    let mut out = String::new();
    prometheus(&odd, &mut out);
    assert!(out.contains(r#"uniproxy_vrrp_adverts_sent_total{section="web",interface="a\"b\\c",id="51"} 73"#), "{out}");
    let mut out = String::new();
    prometheus(&VrrpState::default(), &mut out);
    assert_eq!(out, "", "nobody pays for what is not there");
}
