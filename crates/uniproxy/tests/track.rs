//! `track` between the sites and the TCP listeners: a server takes the state of another one wherever that is.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use crate::support::{api, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// The state of the server `name` of the proxy `proxy`.
fn status(stat: &str, proxy: &str, name: &str) -> String {
    let at = stat.lines().next().unwrap().split(',').position(|c| c == "status").unwrap();
    let row = stat.lines().find(|l| l.starts_with(&format!("{proxy},{name},"))).unwrap_or_else(|| panic!("no {proxy}/{name} in {stat}"));
    row.split(',').nth(at).unwrap().to_string()
}

#[test]
fn a_server_of_a_listener_goes_with_one_of_a_site_and_the_other_way_round() {
    let well = Arc::new(AtomicBool::new(true));
    let checked = TcpListener::bind("127.0.0.1:0").unwrap();
    let web = checked.local_addr().unwrap();
    let is_well = well.clone();
    std::thread::spawn(move || {
        for s in checked.incoming() {
            let mut s = s.unwrap();
            let _ = s.read(&mut [0; 1024]);
            let status = if is_well.load(SeqCst) { "200 OK" } else { "500 No" };
            let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes());
        }
    });
    let [http, one, two, admin] = [(); 4].map(|()| free_port());
    // `two` tracks what tracks `web`: nothing listens at the servers of the listeners, and nobody asks them.
    let text = format!(
        "listen: {{http: \"127.0.0.1:{http}\", admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nlog: {{access: off}}\n\
         sites:\n  a.test:\n    tls: off\n    routes:\n      - name: web\n        to: [{{addr: \"{web}\", name: w1}}]\n        health: {{path: /, every: 100ms, rise: 1, fall: 1}}\n\
         \x20     - name: back\n        path: /b\n        to: [{{addr: \"127.0.0.1:9\", name: b1, track: db/d1}}]\n\
         tcp:\n  - listen: \"127.0.0.1:{one}\"\n    name: db\n    to: [{{addr: \"127.0.0.1:9\", name: d1, track: web/w1}}]\n\
         \x20 - listen: \"127.0.0.1:{two}\"\n    routes:\n      - name: far\n        to: [{{addr: \"127.0.0.1:9\", name: f1, track: db/d1}}, {{addr: \"127.0.0.1:10\", name: f2, track: f1}}]\n"
    );
    let _running = start(&write_config("track-tcp", &text));
    let far = format!("tcp:127.0.0.1:{two}/far");
    let servers = [("web", "w1"), ("back", "b1"), (&*format!("tcp:127.0.0.1:{one}"), "d1"), (&*far, "f1"), (&*far, "f2")].map(|(p, s)| (p.to_owned(), s));
    let all_are = |wanted: &str| {
        let began = Instant::now();
        loop {
            let stat = api(admin, TOKEN, "show stat");
            let now: Vec<String> = servers.iter().map(|(proxy, name)| status(&stat, proxy, name)).collect();
            if now.iter().all(|s| s.starts_with(wanted)) {
                return;
            }
            assert!(began.elapsed() < Duration::from_secs(10), "not {wanted}: {now:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    all_are("UP");
    well.store(false, SeqCst);
    all_are("DOWN");
    well.store(true, SeqCst);
    all_are("UP");
    api(admin, TOKEN, "set server web/w1 state maint");
    all_are("MAINT");
}
