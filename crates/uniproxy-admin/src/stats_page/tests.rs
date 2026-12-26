use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_core::gate::{Gate, Global};
use uniproxy_core::lb::{AdminState, Algo, Pool, ServerSpec};
use uniproxy_core::overview::{Backend, Mode, count_servers};
use uniproxy_core::stats_page::Deed;
use uniproxy_stats::RegistryBuilder;

use super::*;

/// One frontend and one backend with these servers.
fn keeper(backend: &str, servers: impl Iterator<Item = String>, threads: usize) -> (StatsKeeper, Arc<Pool>) {
    let mut names = RegistryBuilder::new();
    names.frontend("http");
    let id = names.backend(backend);
    let stats = Arc::new(names.build(threads).unwrap());
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
    let specs = servers.map(|name| ServerSpec { name: Some(name), ..ServerSpec::new(addr) }).collect();
    let pool = Pool::with_limits(specs, Algo::RoundRobin);
    count_servers(&stats, id, &pool).unwrap();
    let gate = Gate::new("http", 100, Global::new(100));
    let shown = Backend { id, name: backend.into(), number: 2, guid: None, pool: pool.clone(), published: None, filters: Default::default() };
    (StatsKeeper::new(vec![Overview { mode: Mode::Http, stats, frontends: vec![gate], backends: vec![shown], sockets: Vec::new() }], threads), pool)
}

fn act(backend: &str, server: &str, deed: Deed) -> Act {
    Act { backend: backend.into(), servers: vec![server.into()], deed, who: "ops\nroot".into() }
}

#[test]
fn a_name_is_only_text_in_every_form() {
    let evil = "</td><script>x</script>\"',\nf.1.1,x";
    let (keeper, pool) = keeper(evil, [evil.to_owned()].into_iter(), 1);
    let page = Page { uri: "/s".into(), legends: true, ..Page::default() };
    let admin = View { token: Some("t".into()), ..View::default() };
    let html = keeper.write(&page, &admin, 1 << 20).unwrap();
    assert!(!html.contains("<script") && html.contains("value=\"&lt;/td&gt;&lt;script&gt;x&lt;/script&gt;&quot;&#39;,\u{fffd}f.1.1,x\""), "{html}");
    let form = |form| keeper.write(&page, &View { form, ..View::default() }, 1 << 20).unwrap();
    // The header, and three rows of as many cells: what is in quotes is one cell.
    let csv = form(Form::Csv);
    let (mut quoted, mut rows, mut cells) = (false, 0, Vec::new());
    let mut count = 0;
    for c in csv.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => count += 1,
            '\n' if !quoted => {
                rows += 1;
                cells.push(std::mem::take(&mut count));
            }
            _ => {}
        }
    }
    assert!(rows == 4 && !quoted && cells.windows(2).all(|two| two[0] == two[1]), "{cells:?} {csv}");
    assert!(form(Form::Typed).lines().all(|l| l.split('.').count() >= 5 && l.contains(":----:")));
    let json = form(Form::Json);
    assert!(json.contains("</td><script>x</script>\\\"',\\nf.1.1,x") && json.lines().count() == 1);
    // It is found by that name all the same.
    assert_eq!((keeper.act(&page, &act(evil, evil, Deed::Drain)), pool.servers()[0].admin_state()), (Told::Done, AdminState::Drain));
}

#[test]
fn a_backend_without_servers_has_no_form() {
    let admin = View { token: Some("t".into()), ..View::default() };
    let forms = |servers: &[&str]| {
        let (keeper, _) = keeper("api", servers.iter().map(|s| (*s).to_owned()), 1);
        let html = keeper.write(&Page { uri: "/s".into(), ..Page::default() }, &admin, 1 << 20).unwrap();
        ["<form method=\"post\"", "</form>", "name=\"b\"", "name=\"action\""].map(|part| html.matches(part).count())
    };
    // (The other `</form>` is that of the search.)
    assert_eq!((forms(&[]), forms(&["a", "b"])), ([0, 1, 0, 0], [1, 2, 1, 1]));
}

#[test]
fn deeds_that_are_not_for_a_server_change_nothing() {
    let (keeper, pool) = keeper("api", ["a".to_owned()].into_iter(), 1);
    let server = pool.servers()[0].clone();
    let page = Page::default();
    let run = |deed| keeper.act(&page, &act("api", "a", deed));
    // It has neither checks nor an agent.
    for deed in [Deed::ChecksOff, Deed::ChecksOn, Deed::AgentOff, Deed::AgentOn, Deed::AgentUp, Deed::AgentDown, Deed::Enable, Deed::Start] {
        assert_eq!(run(deed), Told::Nothing, "{deed:?}");
    }
    for (deed, state) in [
        (Deed::Stop, AdminState::Drain),
        (Deed::Start, AdminState::Ready),
        (Deed::Disable, AdminState::Maint),
        (Deed::Enable, AdminState::Ready),
        (Deed::Maint, AdminState::Maint),
        (Deed::Ready, AdminState::Ready),
    ] {
        assert_eq!((run(deed), server.admin_state()), (Told::Done, state), "{deed:?}");
    }
    assert_eq!((run(Deed::HealthDown), server.is_up()), (Told::Done, false));
    assert_eq!((run(Deed::HealthUp), server.is_up()), (Told::Done, true));
    assert_eq!(run(Deed::Shutdown), Told::Done);
    assert_eq!(keeper.act(&page, &act("#2", "a", Deed::Drain)), Told::Done);
    assert_eq!(keeper.unknown(&Page { scope: vec!["api".into(), "http".into(), "x".into()], ..Page::default() }), ["x"]);
}

/// The work grows with the servers and not with their square, and a limit on the size holds.
/// `cargo test -p uniproxy-admin ten_thousand -- --nocapture` tells the times.
#[test]
fn ten_thousand_servers_are_one_page() {
    let (keeper, _) = keeper("api", (0..10_000).map(|i| format!("server-{i}")), 8);
    let page = Page { uri: "/s".into(), ..Page::default() };
    for form in [Form::Html, Form::Csv, Form::Json] {
        let view = View { form, token: Some("t".into()), ..View::default() };
        let began = Instant::now();
        let text = keeper.write(&page, &view, usize::MAX).unwrap();
        let took = began.elapsed();
        uniproxy_rt::note!("{form:?}: {} KB in {took:?}", text.len() / 1000);
        assert!(text.contains("server-9999") && took < Duration::from_secs(20), "{form:?}: {took:?}");
        // (The times that it tells grow meanwhile, each by a figure at most.)
        assert!(keeper.write(&page, &view, text.len() + 30_000).is_ok());
        assert_eq!(keeper.write(&page, &view, text.len() / 2), Err(TooLarge));
    }
    let all = Act { backend: "api".into(), servers: (0..4000).map(|i| format!("server-{i}")).collect(), deed: Deed::Drain, who: "ops".into() };
    let began = Instant::now();
    assert_eq!(keeper.act(&page, &all), Told::Done);
    assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
}
