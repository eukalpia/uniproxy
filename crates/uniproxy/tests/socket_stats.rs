//! `socket_stats` (HAProxy `option socket-stats`): each address of a frontend has a row of its own.

use std::io::{Read, Write};

use crate::support::{api, connect, free_port, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// `column` of the row of `show stat` that is `name` of the proxy `proxy`.
fn cell(stat: &str, proxy: &str, name: &str, column: &str) -> String {
    let at = stat.lines().next().unwrap().trim_start_matches("# ").split(',').position(|c| c == column).unwrap();
    let row = stat.lines().find(|l| l.starts_with(&format!("{proxy},{name},"))).unwrap_or_else(|| panic!("no {proxy}/{name} in {stat}"));
    row.split(',').nth(at).unwrap().to_string()
}

#[test]
fn each_address_has_its_own_row() {
    let [one, two, db, admin, server] = [(); 5].map(|()| free_port());
    let echo = std::net::TcpListener::bind(("127.0.0.1", server)).unwrap();
    std::thread::spawn(move || {
        for s in echo.incoming() {
            let mut s = s.unwrap();
            let mut got = [0; 5];
            s.read_exact(&mut got).unwrap();
            s.write_all(&got).unwrap();
        }
    });
    let text = |stats: bool| {
        format!(
            "listen:\n  http: {{address: [\"127.0.0.1:{one}\", \"127.0.0.1:{two}\"], socket_stats: {stats}}}\n  admin: \"127.0.0.1:{admin}\"\napi: {{token: {TOKEN}}}\nlog: {{access: off}}\nsites:\n  a.test:\n    to: \"127.0.0.1:9\"\n    health: off\n    tls: off\n    http_request: [\"deny if {{ path /no }}\", \"return status 200 content-type text/plain string hello\"]\ntcp:\n  - listen: {{address: \"127.0.0.1:{db}\", socket_stats: {stats}, name: db-in}}\n    to: \"127.0.0.1:{server}\"\n    health: off\n"
        )
    };
    let ask = |port: u16, path: &str| {
        let mut s = connect(port);
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        s.read_to_string(&mut String::new()).unwrap();
    };
    {
        let _running = start(&write_config("socket-stats", &text(true)));
        // (Whoever waits for the port connects as well: what is there already is taken off below.)
        ask(one, "/");
        let before = api(admin, TOKEN, "show stat");
        (0..3).for_each(|_| ask(two, "/"));
        ask(two, "/no");
        let mut open = connect(one);
        let stat = {
            open.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
            open.read_exact(&mut [0; 20]).unwrap();
            api(admin, TOKEN, "show stat")
        };
        let grown = |name: &str, column: &str| cell(&stat, "http", name, column).parse::<u64>().unwrap() - cell(&before, "http", name, column).parse::<u64>().unwrap();
        assert_eq!((grown("sock-1", "stot"), grown("sock-2", "stot")), (1, 4));
        assert_eq!(grown("sock-1", "stot") + grown("sock-2", "stot"), grown("FRONTEND", "stot"));
        assert_eq!((cell(&stat, "http", "sock-1", "scur"), cell(&stat, "http", "sock-2", "scur")), ("1".into(), "0".into()));
        assert_eq!((grown("sock-1", "dreq"), grown("sock-2", "dreq")), (0, 1));
        assert!(grown("sock-2", "bin") > 100 && grown("sock-2", "bout") > 3 * 5);
        assert_eq!((cell(&stat, "http", "sock-2", "type"), cell(&stat, "http", "sock-2", "addr")), ("3".into(), format!("127.0.0.1:{two}")));
        // The only address of a TCP listener has what that has.
        let mut s = connect(db);
        s.write_all(b"hello").unwrap();
        s.read_exact(&mut [0; 5]).unwrap();
        drop(s);
        let listener = format!("tcp:127.0.0.1:{db}");
        let stat = api(admin, TOKEN, "show stat");
        for column in ["stot", "bin", "bout"] {
            assert_eq!(cell(&stat, &listener, "db-in", column), cell(&stat, &listener, "FRONTEND", column), "{column}");
        }
        api(admin, TOKEN, "clear counters all");
        assert_eq!(cell(&api(admin, TOKEN, "show stat"), "http", "sock-2", "stot"), "0");
        assert_eq!(cell(&api(admin, TOKEN, "show stat"), "http", "sock-1", "scur"), "1", "it is open still");
    }
    let _running = start(&write_config("no-socket-stats", &text(false)));
    ask(one, "/");
    assert!(!api(admin, TOKEN, "show stat").contains("sock-"));
}
