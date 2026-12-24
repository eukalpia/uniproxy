//! `show sess` and `shutdown session` with clients of HTTP/1.1 and HTTP/2.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use uniproxy_core::sessions::{self, View, Which};
use uniproxy_rt as rt;

use crate::api_more::{TOKEN, api, with_rig};
use crate::support::*;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

/// The line of `show sess` about this client.
fn line_of(client: SocketAddr, shown: &str) -> String {
    let src = format!(" src={client} ");
    shown.lines().find(|l| l.contains(&src)).unwrap_or_else(|| panic!("no {src}: {shown}")).to_string()
}

fn killed(admin: SocketAddr, line: &str) -> String {
    let (id, _) = line.split_once(':').unwrap();
    api(admin, &format!("shutdown session {id}"), Some(TOKEN))
}

#[test]
fn a_kept_connection_is_shown_with_its_requests_and_can_be_ended() {
    with_rig(|r| {
        let (mut c, mut rest) = (connect(r.front), Vec::new());
        let me = c.local_addr().unwrap();
        let show = |options: &str| api(r.admin, &format!("show sess {options}"), Some(TOKEN));
        let silent = line_of(me, &show(""));
        assert!(silent.contains(" fe=http be=<NONE> srv=<none> ") && silent.ends_with(" requests=0"), "{silent}");
        for _ in 0..2 {
            c.write_all(GET).unwrap();
            assert_eq!(read_resp(&mut c, &mut rest, false).unwrap().status, 200);
        }
        let line = line_of(me, &show("frontend http"));
        let (_, server) = r.server.split_once('/').unwrap();
        assert!(line.contains(&format!(" be=a.test srv={server} ")) && line.ends_with(" requests=2"), "{line}");
        assert_eq!(line_of(me, &show(&format!("server {}", r.server))), line);
        assert!(!show("older 1m").contains(&me.to_string()));
        assert_eq!(show("backend none"), "No such backend.\n");
        assert_eq!(show("frontend none"), "No such frontend.\n");
        assert_eq!(api(r.admin, "show sess", None), "Permission denied\n");

        assert_eq!(killed(r.admin, &line), "");
        assert!(closed(&mut c));
        assert_eq!(killed(r.admin, &line), "No such session (use 'show sess').\n");
    });
}

#[test]
fn an_http2_connection_is_shown_and_ended_as_well() {
    with_rig(|r| {
        let mut c = h2c::Client::connect(r.front);
        for _ in 0..3 {
            let id = c.send("GET", "a.test", "/", &[], None);
            assert_eq!(c.read(id).status, 200);
        }
        let shown = api(r.admin, "show sess backend a.test", Some(TOKEN));
        let line = shown.lines().find(|l| l.ends_with(" requests=3")).unwrap_or_else(|| panic!("{shown}"));
        assert_eq!(killed(r.admin, line), "");
        let since = Instant::now();
        while api(r.admin, "show sess backend a.test", Some(TOKEN)).contains(line.split(' ').next().unwrap()) {
            assert!(since.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(10));
        }
    });
}

/// The connection of this client once it waits for a server.
fn waiting(client: SocketAddr) -> View {
    let since = Instant::now();
    loop {
        let (all, _) = rt::block_on(sessions::list(Which::default(), 1000));
        if let Some(v) = all.into_iter().find(|v| v.client.inet() == Some(client) && v.server.is_some()) {
            return v;
        }
        assert!(since.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_request_that_waits_for_its_server_ends_at_once_and_the_log_says_who_ended_it() {
    let (server, at_work) = counting_backend(Duration::from_secs(20));
    let since = Instant::now();
    let seen = log_lines("%HP %ST %tsc", &format!("    to: [\"{server}\"]\n    health: off\n"), 1, move |p| {
        let mut c = connect(p);
        c.write_all(GET).unwrap();
        while at_work.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(rt::block_on(sessions::kill(waiting(c.local_addr().unwrap()).id)));
        assert!(closed(&mut c));
    });
    assert_eq!(seen, ["/ -1 KH--"]);
    assert!(since.elapsed() < Duration::from_secs(10), "the server is not waited for");
}
