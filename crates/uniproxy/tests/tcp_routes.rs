//! `routes` of a TCP listener, through the program: real clients, and servers that say which
//! pool they belong to.

use crate::support;

use std::io::Read;
use std::net::TcpListener;
use std::time::Duration;

use support::{connect, free_port, start, write_config};

/// A server that sends its tag at once, then echoes.
fn tagged(tag: u8) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                use std::io::Write;
                if s.write_all(&[tag]).is_err() {
                    return;
                }
                let mut got = [0u8; 64];
                while let Ok(n @ 1..) = s.read(&mut got) {
                    if s.write_all(&got[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// The tag of the server that answers, read within `wait`; `None` when nothing comes in time.
fn tag_within(listen: u16, wait: Duration) -> Option<u8> {
    let mut c = connect(listen);
    c.set_read_timeout(Some(wait)).unwrap();
    let mut tag = [0u8; 1];
    match c.read_exact(&mut tag) {
        Ok(()) => Some(tag[0]),
        Err(_) => None,
    }
}

/// A listener with a default pool (`A`) and one route for the client `{ src 127.0.0.1 }` to `B`;
/// the route's condition is `cond`.
fn routed_config(listen: u16, a: u16, b: u16, cond: &str) -> String {
    format!(
        "tcp:\n\
         \x20 - listen: \"127.0.0.1:{listen}\"\n\
         \x20   health: off\n\
         \x20   to: [\"127.0.0.1:{a}\"]\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{cond}\"\n\
         \x20       to: [\"127.0.0.1:{b}\"]\n"
    )
}

#[test]
fn a_client_that_matches_a_route_goes_to_its_pool() {
    let (a, b, listen) = (tagged(b'A'), tagged(b'B'), free_port());
    let _running = start(&write_config("tcp-route-match", &routed_config(listen, a, b, "{ src 127.0.0.1 }")));
    assert_eq!(tag_within(listen, Duration::from_secs(5)), Some(b'B'), "the route takes the client it matches");
}

#[test]
fn a_client_that_matches_no_route_goes_to_the_default_pool() {
    let (a, b, listen) = (tagged(b'A'), tagged(b'B'), free_port());
    let _running = start(&write_config("tcp-route-default", &routed_config(listen, a, b, "{ src 10.9.9.9 }")));
    assert_eq!(tag_within(listen, Duration::from_secs(5)), Some(b'A'), "no route matches: the listener's own servers");
}

#[test]
fn routes_without_a_default_pool_close_what_no_route_takes() {
    let (b, listen) = (tagged(b'B'), free_port());
    let config = format!(
        "tcp:\n\
         \x20 - listen: \"127.0.0.1:{listen}\"\n\
         \x20   health: off\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{{ src 10.9.9.9 }}\"\n\
         \x20       to: [\"127.0.0.1:{b}\"]\n"
    );
    let _running = start(&write_config("tcp-route-nosrv", &config));
    let mut c = connect(listen);
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut byte = [0u8; 1];
    match c.read(&mut byte) {
        Ok(0) => {}
        other => panic!("a client that no route takes must be closed, got {other:?}"),
    }
}

// ---- Below: state across a reload, names, drain, checks, SNI, retries, the warning. ----

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Waits until `done` holds; the test fails after 15 s.
fn until(what: &str, done: impl Fn() -> bool) {
    let by = std::time::Instant::now() + Duration::from_secs(15);
    while !done() {
        assert!(std::time::Instant::now() < by, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The processes that are children of `master`: its workers.
fn workers(master: u32) -> Vec<u32> {
    let out = std::process::Command::new("pgrep").args(["-P", &master.to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| l.trim().parse().ok()).collect()
}

/// SIGHUP, and the reload is over when the worker that was running has gone.
fn reload(p: &support::Proc) {
    let master = p.0.id();
    let old = workers(master);
    assert_eq!(old.len(), 1, "one worker before the reload");
    assert!(std::process::Command::new("kill").args(["-HUP", &master.to_string()]).status().unwrap().success());
    until("the reload ends", || matches!(workers(master).as_slice(), [only] if !old.contains(only)));
}

/// The row of server `server` in `show servers state`: its fields, split at spaces.
fn row(state: &str, server: &str) -> Vec<String> {
    let line = state.lines().find(|l| l.split(' ').nth(3) == Some(server)).unwrap_or_else(|| panic!("no {server} in {state}"));
    line.split(' ').map(str::to_owned).collect()
}

/// The weight and the operational state of a server, from its row.
fn weight_and_state(state: &str, server: &str) -> (String, String) {
    let r = row(state, server);
    (r[7].clone(), r[5].clone())
}

/// A listener on `listen` with its admin endpoint, its state file and its own lines.
fn with_admin(name: &str, listen: u16, admin: u16, file: &std::path::Path, body: &str) -> std::path::PathBuf {
    support::write_config(name, &with_admin_text(listen, admin, file, body))
}

/// A state file of this test, not there yet.
fn state_file(name: &str) -> std::path::PathBuf {
    let p = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}.state", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// The two routes of the reload test. Both name the server `x` at the address `shared`, and the
/// default pool has its own server. `second` is the name of the second route.
fn reload_body(shared: u16, default: u16, second: &str) -> String {
    format!(
        "    health: off\n\
         \x20   to: [{{addr: \"127.0.0.1:{default}\", name: d}}]\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{{ src 10.9.9.9 }}\"\n\
         \x20       to: [{{addr: \"127.0.0.1:{shared}\", name: x}}]\n\
         \x20     - name: {second}\n\
         \x20       if: \"{{ src 10.8.8.8 }}\"\n\
         \x20       to: [{{addr: \"127.0.0.1:{shared}\", name: x}}]\n"
    )
}

/// State of a route survives a reload by its name: the same server address in two routes keeps
/// two states; a route renamed starts from the configuration; the state of the old name is not
/// given to another route.
#[test]
fn a_route_keeps_its_own_state_across_a_reload_and_a_renamed_one_does_not_take_another() {
    let (listen, admin, shared, default) = (free_port(), free_port(), tagged(b'S'), tagged(b'D'));
    let file = state_file("tcp-routes-reload");
    let config = with_admin("tcp-routes-reload", listen, admin, &file, &reload_body(shared, default, "shop"));
    let proc_ = support::start(&config);
    let mail = format!("tcp:127.0.0.1:{listen}/mail");
    let shop = format!("tcp:127.0.0.1:{listen}/shop");
    assert_eq!(support::api(admin, TOKEN, &format!("set server {mail}/x weight 7")), "");
    assert_eq!(support::api(admin, TOKEN, &format!("set server {shop}/x weight 5")), "");
    // Written before the reload: the master asks the worker every few seconds, and the reload asks it too.
    reload(&proc_);
    let after = support::api(admin, TOKEN, &format!("show servers state {mail}"));
    assert_eq!(weight_and_state(&after, "x").0, "7", "mail keeps its own weight: {after}");
    let after = support::api(admin, TOKEN, &format!("show servers state {shop}"));
    assert_eq!(weight_and_state(&after, "x").0, "5", "shop keeps the state of its name: {after}");
    drop(proc_);
    let _ = std::fs::remove_file(&file);
}

/// A route that is renamed takes nothing from the route it was: after the rename the old name has
/// no state, and the new one has the configuration's.
#[test]
fn a_renamed_route_starts_from_the_configuration() {
    let (listen, admin, shared, default) = (free_port(), free_port(), tagged(b'S'), tagged(b'D'));
    let file = state_file("tcp-routes-rename");
    let config = with_admin("tcp-routes-rename", listen, admin, &file, &reload_body(shared, default, "web"));
    let proc_ = support::start(&config);
    let web = format!("tcp:127.0.0.1:{listen}/web");
    assert_eq!(support::api(admin, TOKEN, &format!("set server {web}/x weight 5")), "");
    // The configuration renames `web` to `shop`, and gives shop the address of web.
    std::fs::write(&config, with_admin_text(listen, admin, &file, &reload_body(shared, default, "shop"))).unwrap();
    reload(&proc_);
    let shop = format!("tcp:127.0.0.1:{listen}/shop");
    let state = support::api(admin, TOKEN, &format!("show servers state {shop}"));
    assert_eq!(weight_and_state(&state, "x").0, "1", "shop has no state of web: {state}");
    drop(proc_);
    let _ = std::fs::remove_file(&file);
}

fn with_admin_text(listen: u16, admin: u16, file: &std::path::Path, body: &str) -> String {
    format!(
        "listen: {{admin: \"127.0.0.1:{admin}\"}}\napi: {{token: {TOKEN}}}\nserver_state: {{file: \"{}\"}}\ntcp:\n  - listen: \"127.0.0.1:{listen}\"\n{body}",
        file.display()
    )
}

/// Checks of one pool: its server fails, the other pool does not change, and clients of the
/// other pool still get it.
#[test]
fn a_failing_check_in_one_pool_does_not_touch_the_other() {
    let (listen, admin, default) = (free_port(), free_port(), tagged(b'D'));
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let file = state_file("tcp-routes-checks");
    let body = format!(
        "    health: off\n\
         \x20   to: [{{addr: \"127.0.0.1:{default}\", name: d}}]\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{{ src 10.9.9.9 }}\"\n\
         \x20       health: {{every: 200ms, timeout: 100ms, rise: 1, fall: 1}}\n\
         \x20       to: [{{addr: \"127.0.0.1:{dead}\", name: m}}]\n"
    );
    let _running = support::start(&with_admin("tcp-routes-checks", listen, admin, &file, &body));
    let mail = format!("tcp:127.0.0.1:{listen}/mail");
    until("the check of mail marks its server down", || {
        let (_, op) = weight_and_state(&support::api(admin, TOKEN, &format!("show servers state {mail}")), "m");
        op == "0"
    });
    let default_state = support::api(admin, TOKEN, &format!("show servers state tcp:127.0.0.1:{listen}"));
    assert_ne!(weight_and_state(&default_state, "d").1, "0", "the default pool's server is not down: {default_state}");
    assert_eq!(tag_within(listen, Duration::from_secs(5)), Some(b'D'), "the other pool still serves its clients");
}

/// A TLS ClientHello that names `sni`: the record, the handshake, and the server_name extension.
fn client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut server_name = vec![0u8];
    server_name.extend((name.len() as u16).to_be_bytes());
    server_name.extend(name);
    let mut ext = vec![0u8, 0];
    ext.extend(((server_name.len() + 2) as u16).to_be_bytes());
    ext.extend((server_name.len() as u16).to_be_bytes());
    ext.extend(server_name);
    let mut body = vec![0x03, 0x03];
    body.extend([0u8; 32]); // random
    body.push(0); // no session id
    body.extend([0, 2, 0x13, 0x01]); // one cipher suite
    body.extend([1, 0]); // no compression
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![0x01];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

/// The route is chosen by the SNI of the ClientHello, which comes in two pieces: the rule waits
/// for the hello, and then the route takes the client.
#[test]
fn the_route_is_chosen_by_sni_when_the_hello_comes_in_two_pieces() {
    use std::io::Write;
    let (listen, mail, default) = (free_port(), tagged(b'M'), tagged(b'D'));
    let body = format!(
        "    tcp_request: [\"inspect-delay 5s\", \"content accept if {{ req.ssl_hello_type 1 }}\"]\n\
         \x20   health: off\n\
         \x20   to: [{{addr: \"127.0.0.1:{default}\", name: d}}]\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{{ req.ssl_sni -i mail.example.com }}\"\n\
         \x20       to: [{{addr: \"127.0.0.1:{mail}\", name: m}}]\n"
    );
    let file = state_file("tcp-routes-sni");
    let _running = support::start(&with_admin("tcp-routes-sni", listen, free_port(), &file, &body));
    let hello = client_hello("mail.example.com");
    let mut c = connect(listen);
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let cut = 20;
    c.write_all(&hello[..cut]).unwrap();
    c.write_all(&hello[cut..]).unwrap();
    let mut tag = [0u8; 1];
    c.read_exact(&mut tag).unwrap();
    assert_eq!(tag[0], b'M', "the SNI names the mail route");
    drop(c);
    // Another name takes no route: the default pool.
    let mut c = connect(listen);
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(&client_hello("other.example.org")).unwrap();
    c.read_exact(&mut tag).unwrap();
    assert_eq!(tag[0], b'D', "another name gets the default pool");
}

/// A drained server of one pool takes no new client, and the other servers of that pool take them.
#[test]
fn a_drained_server_of_one_pool_takes_no_client_and_its_siblings_do() {
    let (listen, admin, default, b, c) = (free_port(), free_port(), tagged(b'D'), tagged(b'B'), tagged(b'C'));
    let body = format!(
        "    health: off\n\
         \x20   to: [{{addr: \"127.0.0.1:{default}\", name: d}}]\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{{ src 127.0.0.1 }}\"\n\
         \x20       to: [{{addr: \"127.0.0.1:{b}\", name: s1}}, {{addr: \"127.0.0.1:{c}\", name: s2}}]\n"
    );
    let _running = support::start(&with_admin("tcp-routes-drain", listen, admin, &state_file("tcp-routes-drain"), &body));
    let mail = format!("tcp:127.0.0.1:{listen}/mail");
    assert_eq!(support::api(admin, TOKEN, &format!("set server {mail}/s1 state drain")), "");
    let state = support::api(admin, TOKEN, &format!("show servers state {mail}"));
    assert_eq!(row(&state, "s1")[6], "8", "s1 is drained (admin state drain): {state}");
    for _ in 0..10 {
        assert_eq!(tag_within(listen, Duration::from_secs(5)), Some(b'C'), "only s2 takes clients");
    }
}

/// The routes of a listener are named `<listener>/<route>` in the statistics and in the API, and
/// their servers are found under that name.
#[test]
fn the_routes_are_named_in_the_statistics_and_in_the_api() {
    let (listen, admin, default, m1) = (free_port(), free_port(), tagged(b'D'), tagged(b'M'));
    let body = format!(
        "    health: off\n\
         \x20   to: [{{addr: \"127.0.0.1:{default}\", name: d}}]\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{{ src 10.9.9.9 }}\"\n\
         \x20       to: [{{addr: \"127.0.0.1:{m1}\", name: m1}}]\n"
    );
    let _running = support::start(&with_admin("tcp-routes-names", listen, admin, &state_file("tcp-routes-names"), &body));
    let mail = format!("tcp:127.0.0.1:{listen}/mail");
    let stat = support::api(admin, TOKEN, "show stat");
    assert!(stat.contains(&mail), "show stat names the route: {stat}");
    let backends = support::api(admin, TOKEN, "show backend");
    assert!(backends.contains(&mail), "show backend names the route: {backends}");
    let state = support::api(admin, TOKEN, &format!("show servers state {mail}"));
    assert_eq!(row(&state, "m1")[3], "m1", "its server is listed under the route: {state}");
    let default_state = support::api(admin, TOKEN, &format!("show servers state tcp:127.0.0.1:{listen}"));
    assert!(default_state.contains(" d "), "the default pool keeps its own backend: {default_state}");
}

/// Retries are the route's own: a route with none does not go on to the second server.
#[test]
fn a_route_has_its_own_retries() {
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let alive = tagged(b'B');
    let run = |retries: u32, name: &str| {
        let (listen, admin) = (free_port(), free_port());
        let body = format!(
            "    health: off\n\
             \x20   to: [{{addr: \"127.0.0.1:{alive}\", name: d}}]\n\
             \x20   routes:\n\
             \x20     - name: mail\n\
             \x20       if: \"{{ src 127.0.0.1 }}\"\n\
             \x20       balance: first\n\
             \x20       retries: {retries}\n\
             \x20       to: [{{addr: \"127.0.0.1:{dead}\", name: x}}, {{addr: \"127.0.0.1:{alive}\", name: y}}]\n"
        );
        let running = support::start(&with_admin(name, listen, admin, &state_file(name), &body));
        (listen, running)
    };
    let (none, _keep_none) = run(0, "tcp-routes-retries-0");
    let mut c = connect(none);
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut byte = [0u8; 1];
    assert!(!matches!(c.read(&mut byte), Ok(1)), "retries 0: the dead first server ends the connection");
    let (one, _keep_one) = run(1, "tcp-routes-retries-1");
    assert_eq!(tag_within(one, Duration::from_secs(5)), Some(b'B'), "retries 1: the second server takes it");
}

/// A condition that reads the first bytes, on a listener without `inspect-delay`, is a warning at
/// `--check`; with `inspect-delay` there is none.
#[test]
fn a_condition_on_bytes_without_inspect_delay_is_warned_at_check() {
    let check = |name: &str, tcp_request: &str| {
        let body = format!(
            "    {tcp_request}\n\
             \x20   to: [{{addr: \"127.0.0.1:{}\", name: d}}]\n\
             \x20   routes:\n\
             \x20     - name: mail\n\
             \x20       if: \"{{ req.ssl_sni -i mail.example.com }}\"\n\
             \x20       to: [{{addr: \"127.0.0.1:{}\", name: m}}]\n",
            tagged(b'D'),
            tagged(b'M')
        );
        let config = support::write_config(name, &format!("tcp:\n  - listen: \"127.0.0.1:{}\"\n{body}", free_port()));
        let out = std::process::Command::new(support::BIN).arg("-c").arg(&config).arg("--check").output().unwrap();
        assert!(out.status.success(), "--check: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let without = check("tcp-routes-warn", "tcp_request: []");
    assert!(without.contains("inspect-delay"), "the warning names what is missing: {without}");
    let with = check("tcp-routes-warn-ok", "tcp_request: [\"inspect-delay 5s\"]");
    assert!(!with.contains("inspect-delay"), "no warning with inspect-delay: {with}");
}

/// The ACLs of the listener are known to its routes, to the `use_server` and the `stick` lines of
/// a route: the route names `is_src`, which the listener defines.
#[test]
fn a_route_and_its_pins_and_sticks_use_the_acls_of_the_listener() {
    let (listen, admin, default, x) = (free_port(), free_port(), tagged(b'D'), tagged(b'X'));
    let body = format!(
        "    acls:\n\
         \x20     is_src: \"src 127.0.0.1\"\n\
         \x20   health: off\n\
         \x20   to: [{{addr: \"127.0.0.1:{default}\", name: d}}]\n\
         \x20   routes:\n\
         \x20     - name: ssh\n\
         \x20       if: \"is_src\"\n\
         \x20       to: [{{addr: \"127.0.0.1:{x}\", name: x}}]\n\
         \x20       use_server: [\"x if is_src\"]\n\
         \x20       stick: [\"match src table per_ip if is_src\"]\n"
    );
    let text = with_admin_text(listen, admin, &state_file("tcp-routes-acl"), &body).replace(
        "tcp:\n",
        "stick_tables:\n  per_ip: {type: ip, size: 1k, expire: 1m, store: [\"conn_cnt\", \"server_id\"]}\ntcp:\n",
    );
    let _running = support::start(&support::write_config("tcp-routes-acl", &text));
    assert_eq!(tag_within(listen, Duration::from_secs(5)), Some(b'X'), "the route's if, use_server and stick know is_src");
}

/// A connection that no route takes, and the listener has no servers, is logged with `<NOSRV>` as
/// its server and `SC` as its termination state.
#[test]
fn a_connection_no_route_takes_is_logged_with_nosrv_and_sc() {
    let (listen, admin) = (free_port(), free_port());
    let file = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("tcp-routes-nosrv-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let body = "    health: off\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{ src 10.9.9.9 }\"\n\
         \x20       to: [\"127.0.0.1:9\"]\n";
    let text = format!(
        "listen: {{admin: \"127.0.0.1:{admin}\"}}\nlog: {{access: \"{}\", tcp_format: tcplog}}\ntcp:\n  - listen: \"127.0.0.1:{listen}\"\n{body}",
        file.display()
    );
    let _running = support::start(&support::write_config("tcp-routes-nosrv", &text));
    drop(connect(listen));
    until("the connection is logged", || std::fs::read_to_string(&file).is_ok_and(|t| t.lines().any(|l| l.contains("<NOSRV>"))));
    let line = std::fs::read_to_string(&file).unwrap().lines().find(|l| l.contains("<NOSRV>")).unwrap().to_owned();
    assert!(line.contains(" SC"), "termination state SC: {line}");
}

#[test]
fn the_log_names_the_route_that_took_the_connection() {
    let (listen, a, b) = (free_port(), tagged(b'A'), tagged(b'B'));
    let file = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("tcp-routes-named-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let text = format!(
        "log: {{access: \"{}\", tcp_format: \"to %b/%s\"}}\n\
         tcp:\n\
         \x20 - listen: \"127.0.0.1:{listen}\"\n\
         \x20   health: off\n\
         \x20   to: [{{addr: \"127.0.0.1:{a}\", name: own}}]\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{{ src 127.0.0.2 }}\"\n\
         \x20       to: [\"127.0.0.1:{a}\"]\n\
         \x20     - name: web\n\
         \x20       if: \"{{ src 127.0.0.1 }} {{ rand(2) lt 1 }}\"\n\
         \x20       to: [{{addr: \"127.0.0.1:{b}\", name: w1}}]\n",
        file.display()
    );
    let _running = support::start(&support::write_config("tcp-routes-named", &text));
    let mut by_tag = [0, 0];
    while by_tag.contains(&0) {
        let tag = tag_within(listen, Duration::from_secs(5)).unwrap();
        by_tag[usize::from(tag - b'A')] += 1;
    }
    let counted = |what: &str| std::fs::read_to_string(&file).map_or(0, |t| t.lines().filter(|l| l.contains(what)).count());
    until("both are logged", || counted(&format!("to tcp:127.0.0.1:{listen}/own")) == by_tag[0] && counted(&format!("to tcp:127.0.0.1:{listen}/web/w1")) == by_tag[1]);
}

/// `use_route: <name>` gives the pool of the named route, and that route's condition is not checked.
#[test]
fn a_use_route_gives_the_pool_of_the_named_route_without_its_condition() {
    let (listen, default, b) = (free_port(), tagged(b'D'), tagged(b'B'));
    let body = format!(
        "    health: off\n\
         \x20   to: [{{addr: \"127.0.0.1:{default}\", name: d}}]\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{{ src 10.9.9.9 }}\"\n\
         \x20       to: [{{addr: \"127.0.0.1:{b}\", name: m}}]\n\
         \x20     - if: \"{{ src 127.0.0.1 }}\"\n\
         \x20       use_route: mail\n"
    );
    let _running = support::start(&support::write_config("tcp-routes-use", &format!("tcp:\n  - listen: \"127.0.0.1:{listen}\"\n{body}")));
    assert_eq!(tag_within(listen, Duration::from_secs(5)), Some(b'B'), "the use_route takes the pool of mail");
}

/// `use_route: "<format>"` names a route for the client; a name that no `by_name` route has gives
/// the default pool.
#[test]
fn a_format_names_a_by_name_route_and_an_unknown_name_gives_the_default_pool() {
    let (default, b) = (tagged(b'D'), tagged(b'B'));
    let run = |name: &str, by_name: &str| {
        let listen = free_port();
        let body = format!(
            "    health: off\n\
             \x20   to: [{{addr: \"127.0.0.1:{default}\", name: d}}]\n\
             \x20   routes:\n\
             \x20     - name: \"{name}\"\n\
             \x20       if: \"{{ src 10.9.9.9 }}\"\n\
             \x20       {by_name}\n\
             \x20       to: [{{addr: \"127.0.0.1:{b}\", name: m}}]\n\
             \x20     - use_route: \"%[src]\"\n"
        );
        let running = support::start(&support::write_config(&format!("tcp-routes-format-{listen}"), &format!("tcp:\n  - listen: \"127.0.0.1:{listen}\"\n{body}")));
        (listen, running)
    };
    // The client is 127.0.0.1: a route of that name, which may be named, takes the client.
    let (named, _running) = run("127.0.0.1", "by_name: true");
    assert_eq!(tag_within(named, Duration::from_secs(5)), Some(b'B'), "the name gives the route");
    // Without by_name the route is not named: the default pool takes the client.
    let (plain, _running2) = run("127.0.0.1", "by_name: false");
    assert_eq!(tag_within(plain, Duration::from_secs(5)), Some(b'D'), "a route that is not by_name is not named");
}

/// `connect` of a route is the route's own: a server that does not accept (its listen queue is full)
/// ends the connection after the route's connect timeout, not after the default one of 5 s.
#[test]
fn the_connect_timeout_of_a_route_counts_at_run_time() {
    let full = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = full.local_addr().unwrap().port();
    // Fill the listen queue: connections that nobody accepts. Each connect waits in its own thread.
    for _ in 0..256 {
        std::thread::spawn(move || {
            let _ = std::net::TcpStream::connect(("127.0.0.1", silent));
            std::thread::park();
        });
    }
    let (listen, default) = (free_port(), tagged(b'D'));
    let body = format!(
        "    health: off\n\
         \x20   to: [{{addr: \"127.0.0.1:{default}\", name: d}}]\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{{ src 127.0.0.1 }}\"\n\
         \x20       timeouts: {{connect: 300ms}}\n\
         \x20       to: [{{addr: \"127.0.0.1:{silent}\", name: s}}]\n"
    );
    let _running = support::start(&support::write_config("tcp-routes-connect", &format!("tcp:\n  - listen: \"127.0.0.1:{listen}\"\n{body}")));
    let started = std::time::Instant::now();
    let mut c = connect(listen);
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut byte = [0u8; 1];
    let got = c.read(&mut byte);
    assert!(!matches!(got, Ok(1)), "no server answers: the client is closed");
    assert!(started.elapsed() < Duration::from_secs(3), "the route's connect timeout (300 ms) ends it, not the default 5 s: {:?}", started.elapsed());
}

/// `queue` of a route is the route's own: a client that waits for the only server of a route with
/// `max_connections: 1` is given up after the route's queue timeout, not after the default 5 s.
#[test]
fn the_queue_timeout_of_a_route_counts_at_run_time() {
    let (listen, default, x) = (free_port(), tagged(b'D'), tagged(b'X'));
    let body = format!(
        "    health: off\n\
         \x20   to: [{{addr: \"127.0.0.1:{default}\", name: d}}]\n\
         \x20   routes:\n\
         \x20     - name: mail\n\
         \x20       if: \"{{ src 127.0.0.1 }}\"\n\
         \x20       timeouts: {{queue: 300ms}}\n\
         \x20       to: [{{addr: \"127.0.0.1:{x}\", name: x, max_connections: 1}}]\n"
    );
    let _running = support::start(&support::write_config("tcp-routes-queue", &format!("tcp:\n  - listen: \"127.0.0.1:{listen}\"\n{body}")));
    // The first client takes the only connection of the server and keeps it.
    let mut held = connect(listen);
    held.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut tag = [0u8; 1];
    held.read_exact(&mut tag).unwrap();
    assert_eq!(tag[0], b'X');
    let started = std::time::Instant::now();
    let mut waiting = connect(listen);
    waiting.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let got = waiting.read(&mut tag);
    assert!(!matches!(got, Ok(1)), "the second client waits, then is given up");
    assert!(started.elapsed() < Duration::from_secs(3), "the route's queue timeout (300 ms) ends the wait, not the default 5 s: {:?}", started.elapsed());
    drop(held);
}

/// The rules that the importer writes for `tcp-request content` in `mode http` (an `unless` after
/// an accept, a `set-var` on the source) and `reject` in an answer load and check: `--check` accepts.
#[test]
fn tcp_content_rules_of_http_load_at_check() {
    let text = "sites:\n  \"*\":\n    tls: off\n    http_request:\n      - \"reject unless { src 10.0.0.0/8 }\"\n      - \"set-var(txn.s) src\"\n    http_response:\n      - \"reject if { src 1.1.1.1 }\"\n    routes:\n      - name: app\n        path: \"/*\"\n        to: [\"127.0.0.1:9\"]\n        health: off\n";
    let config = support::write_config("tcp-routes-http-content", text);
    let out = std::process::Command::new(support::BIN).arg("-c").arg(&config).arg("--check").output().unwrap();
    assert!(out.status.success(), "--check: {}", String::from_utf8_lossy(&out.stderr));
}
