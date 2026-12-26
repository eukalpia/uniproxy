//! Runtime API over HTTP, the second batch: agents, process variables, and the maxima
//! columns of `show stat`.

use crate::api_more::{TOKEN, api, with_rig};

#[test]
fn enable_agent_needs_an_agent_check_and_disable_agent_always_works() {
    let out = with_rig(|r| {
        let name = r.server.clone();
        vec![
            api(r.admin, &format!("enable agent {name}"), Some(TOKEN)),
            api(r.admin, &format!("disable agent {name}"), Some(TOKEN)),
            api(r.admin, &format!("enable agent {name}"), None),
        ]
    });
    assert_eq!(out[0], "Agent was not configured on this server, cannot enable.\n");
    assert_eq!(out[1], "");
    assert_eq!(out[2], "Permission denied\n");
}

#[test]
fn set_anon_global_key_is_the_key_of_set_anon_on_without_one() {
    let out = with_rig(|r| {
        vec![
            api(r.admin, "set anon global-key 77; set anon on; show anon", Some(TOKEN)),
            api(r.admin, "set anon global-key 0", Some(TOKEN)),
        ]
    });
    assert_eq!(out[0], "Anonymized mode enabled\nKey : 77\n");
    assert_eq!(out[1], "");
}

#[test]
fn process_variables_are_set_in_experimental_mode_and_read_back() {
    let out = with_rig(|r| {
        vec![
            api(r.admin, "get var proc.greeting", Some(TOKEN)),
            api(r.admin, "set var proc.greeting fmt hi there", Some(TOKEN)),
            api(r.admin, "experimental-mode on; set var proc.greeting fmt hi there; get var proc.greeting", Some(TOKEN)),
        ]
    });
    assert_eq!(out[0], "Variable not found.\n");
    assert_eq!(out[1], "This command is restricted to experimental mode only.\n");
    assert_eq!(out[2], "proc.greeting: type=str value=<hi there>\n");
}

#[test]
fn show_stat_has_the_maxima_and_the_server_queue_maximum() {
    let stat = with_rig(|r| api(r.admin, "show stat", None));
    let header = stat.lines().next().unwrap_or_default();
    for column in ["smax", "rate_max", "qmax", "lbtot"] {
        assert!(header.split(',').any(|c| c == column), "{column} missing in {header}");
    }
}

/// The most requests that a server and its backend had at once, as HAProxy's `smax`.
#[test]
fn smax_is_the_most_requests_at_once() {
    use crate::support::{admin_of, client, front, one, service};
    use std::io::{Read, Write};

    // It answers when three requests are there.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        loop {
            let mut open: Vec<_> = listener.incoming().flatten().take(3).collect();
            for s in &mut open {
                let mut head = [0; 1024];
                let _ = s.read(&mut head);
            }
            for s in &mut open {
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            }
        }
    });
    uniproxy_rt::block_on(async move {
        let yaml = format!("api: {{ token: \"{TOKEN}\" }}\nsites:\n  a.test:\n    to: [\"{at}\"]\n    health: off\n");
        let svc = service(&yaml, uniproxy_http::HttpOptions::default());
        let (to, admin) = (front(&svc, None), admin_of(&svc, Some(TOKEN)));
        client(move || {
            let most = || {
                let stat = api(admin, "show stat", None);
                let header: Vec<&str> = stat.lines().next().unwrap().trim_start_matches("# ").split(',').collect();
                let of = |name: &str| header.iter().position(|h| *h == name).unwrap();
                let row = |start: &str| {
                    let row: Vec<&str> = stat.lines().find(|l| l.starts_with(start)).unwrap().split(',').collect();
                    [row[of("smax")].to_owned(), row[of("scur")].to_owned()]
                };
                assert_eq!(row("a.test,BACKEND,"), row(&format!("a.test,{at},")));
                row("a.test,BACKEND,")
            };
            assert_eq!(most(), ["0", "0"]);
            let all: Vec<_> = (0..3)
                .map(|_| std::thread::spawn(move || one(to, b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap().status))
                .collect();
            assert!(all.into_iter().all(|t| t.join().unwrap() == 200));
            assert_eq!(most(), ["3", "0"]);
            assert!(api(admin, "clear counters", Some(TOKEN)).trim().is_empty());
            assert_eq!(most(), ["0", "0"]);
        })
        .await;
    });
}
