//! `listen.more` in the running program: several addresses, each with its own sites and certificates,
//! over reloads, a crash, without a master, and in what `--check` says.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use crate::support::master::{Master, wait_for};
use crate::support::tls::{handshake, leaf, seen, talk};
use crate::support::{BIN, Proc, api, connect, free_port, get, start, write_config};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// A site that sends everybody to `https://<name>/`: so it says who has answered.
fn site(key: &str, name: &str, more: &str) -> String {
    format!("  \"{key}\":\n    routes: [{{ redirect: {{ to: \"https://{name}/\", code: 302 }} }}]\n{more}")
}

/// Who has answered this request, or with what status.
fn who(answer: &str) -> String {
    let field = |name: &str| answer.lines().find_map(|l| l.strip_prefix(name)).map(str::trim);
    match field("location: https://") {
        Some(name) => name.trim_end_matches('/').to_owned(),
        None => answer.get(9..12).unwrap_or(answer).to_owned(),
    }
}

/// The same on a connection that stays.
fn ask(s: &mut TcpStream, host: &str) -> Option<String> {
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).ok()?;
    let (mut said, mut buf) = (Vec::new(), [0; 4096]);
    while !said.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut buf).ok().filter(|n| *n > 0)?;
        said.extend_from_slice(&buf[..n]);
    }
    Some(who(&String::from_utf8_lossy(&said).to_ascii_lowercase()))
}

fn at(port: u16, host: &str) -> String {
    ask(&mut connect(port), host).expect("an answer")
}

fn is_refused(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused)
}

/// The main address, and `more`: the name of each, its port and what its site `*` is called.
fn config(tag: &str, main: u16, more: &[(&str, u16, &str)]) -> PathBuf {
    let mut text = format!("run: {{ hard_stop_after: 20s }}\nlog: {{ access: off }}\nlisten:\n  http: \"127.0.0.1:{main}\"\n  https: off\n");
    if !more.is_empty() {
        text += "  more:\n";
    }
    more.iter().for_each(|(name, port, _)| _ = writeln!(text, "    {name}: \"127.0.0.1:{port}\""));
    text += "sites:\n";
    text += &site("a.test", "main", "    tls: off\n");
    more.iter().for_each(|(name, _, says)| text += &site(&format!("*@{name}"), says, ""));
    write_config(tag, &text)
}

#[test]
fn every_address_has_its_sites_with_a_master_and_without() {
    for alone in [false, true] {
        let (main, one, two) = (free_port(), free_port(), free_port());
        let file = config(&format!("more-serves-{alone}"), main, &[("one", one, "one"), ("two", two, "two")]);
        let mut command = Command::new(BIN);
        command.arg("-c").arg(&file).args(["--threads", "2"]);
        let _running = Proc(if alone { command.arg("--no-supervisor") } else { &mut command }.spawn().unwrap());
        assert_eq!((at(main, "a.test"), at(main, "b.test")), ("main".into(), "404".into()));
        for host in ["a.test", "b.test"] {
            assert_eq!((at(one, host), at(two, host)), ("one".into(), "two".into()), "{host}, alone: {alone}");
        }
    }
}

/// While addresses come, go and change, nobody on the others loses a request or a connection.
#[test]
fn a_reload_adds_changes_and_removes_addresses() {
    let (main, one, two) = (free_port(), free_port(), free_port());
    let of = |more: &[(&str, u16, &str)]| config("more-reload", main, more);
    let m = Master::start(&of(&[]));
    assert!(is_refused(one));

    let stop = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(AtomicU32::new(0));
    let busy = std::thread::spawn({
        let (stop, asked) = (stop.clone(), asked.clone());
        move || {
            while !stop.load(Ordering::Relaxed) {
                assert_eq!(at(main, "a.test"), "main");
                asked.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    of(&[("one", one, "first")]);
    m.reload();
    assert_eq!((at(one, "a.test"), at(main, "a.test")), ("first".into(), "main".into()));
    // Another site on the same address, and one address more.
    of(&[("one", one, "second"), ("two", two, "two")]);
    m.reload();
    wait_for("the new worker has it alone", Duration::from_secs(5), || at(one, "x") == "second");
    assert_eq!((at(one, "x"), at(two, "x")), ("second".into(), "two".into()));
    // The names change places: the address says who answers, and not the order.
    of(&[("two", one, "two"), ("one", two, "one")]);
    m.reload();
    wait_for("the names have changed places", Duration::from_secs(5), || (at(one, "x"), at(two, "x")) == ("two".into(), "one".into()));
    // A port of a name goes to another one.
    let three = free_port();
    of(&[("two", three, "two")]);
    m.reload();
    assert_eq!(at(three, "x"), "two");
    wait_for("the ports are refused", Duration::from_secs(5), || is_refused(one) && is_refused(two));
    // A mistake changes nothing.
    write_config("more-reload", &std::fs::read_to_string(of(&[("two", three, "two")])).unwrap().replace("*@two", "*@tow"));
    let before = m.times("reload failed");
    crate::support::master::kill("-HUP", m.pid());
    m.hears_again("reload failed", before);
    assert_eq!((at(three, "x"), at(main, "a.test")), ("two".into(), "main".into()));

    stop.store(true, Ordering::Relaxed);
    busy.join().expect("no request to the main address was lost");
    assert!(asked.load(Ordering::Relaxed) > 20);
}

/// The master keeps the addresses open: who comes while there is no worker waits for the next one.
#[test]
fn after_a_crash_all_addresses_serve_and_what_was_shut_as_well() {
    let (main, one, admin) = (free_port(), free_port(), free_port());
    let file = config("more-crash", main, &[("one", one, "one")]);
    let text = std::fs::read_to_string(&file).unwrap();
    write_config("more-crash", &format!("api: {{ token: {TOKEN} }}\n{}", text.replace("  https: off\n", &format!("  https: off\n  admin: \"127.0.0.1:{admin}\"\n"))));
    let m = Master::start(&file);
    assert_eq!(at(one, "x"), "one");
    m.crash();
    assert_eq!((at(one, "x"), at(main, "a.test")), ("one".into(), "main".into()));

    assert_eq!(api(admin, TOKEN, "disable frontend one").trim(), "");
    assert!(api(admin, TOKEN, "show stat").lines().any(|l| l.starts_with("one,FRONTEND,") && l.contains(",STOP,")));
    assert_eq!(api(admin, TOKEN, "enable frontend one").trim(), "");
    assert_eq!(api(admin, TOKEN, "shutdown frontend one").trim(), "");
    wait_for("the port is free", Duration::from_secs(10), || is_refused(one));
    assert_eq!(api(admin, TOKEN, "enable frontend one"), "No such frontend.\n");
    assert_eq!(at(main, "a.test"), "main");
    m.crash();
    assert_eq!(at(one, "x"), "one");
    assert!(get(admin, "/metrics").lines().any(|l| l.contains("\"one\"")));
}

#[test]
fn an_address_may_be_several_and_a_socket() {
    let (main, other, one, two) = (free_port(), free_port(), free_port(), free_port());
    let sock = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("more-{}.sock", std::process::id()));
    let text = format!(
        "log: {{ access: off }}\nlisten:\n  http: [\"127.0.0.1:{main}\", \"127.0.0.1:{other}\"]\n  more:\n    x: {{ address: [\"127.0.0.1:{one}\", \"127.0.0.1:{two}\", \"unix:{}\"], max_connections: 50 }}\nsites:\n{}{}",
        sock.display(),
        site("a.test", "main", "    tls: off\n"),
        site("*@x", "x", "")
    );
    let _running = start(&write_config("more-several", &text));
    assert_eq!([main, other, one, two].map(|p| at(p, "a.test")), ["main", "main", "x", "x"]);
    let mut s = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    assert_eq!(who(&said.to_ascii_lowercase()), "x");
}

/// Each address shows the certificates of its own sites, and no other.
#[test]
fn an_address_with_tls_shows_only_the_certificates_of_its_sites() {
    let (http, main, one, two) = (free_port(), free_port(), free_port(), free_port());
    let names = ["a.test", "secret.test", "all.test", "set.test", "idle.test"];
    let certs = names.map(|n| leaf(&[n]));
    let files = names.map(|n| write_config(&format!("more-tls-{n}"), &certs[names.iter().position(|x| *x == n).unwrap()].both()));
    let own = |i: usize| format!("    tls: {{ cert: {0:?}, key: {0:?} }}\n", files[i]);
    let text = format!(
        "log: {{ access: off }}\ntls: {{ certs: [{:?}, {:?}] }}\nlisten:\n  http: \"127.0.0.1:{http}\"\n  https: \"127.0.0.1:{main}\"\n  more:\n    one: {{ address: \"127.0.0.1:{one}\", tls: true }}\n    two: {{ address: \"127.0.0.1:{two}\", tls: true }}\nsites:\n{}{}{}{}",
        files[3],
        files[4],
        site("a.test", "main", &own(0)),
        site("secret.test@one", "secret", &own(1)),
        site("set.test@one", "set", ""),
        site("*@two", "all", &own(2)),
    );
    let _running = start(&write_config("more-tls", &text));
    let shown = |port: u16, name: &str| seen(port, name).map(|der| names[certs.iter().position(|c| c.der == der).unwrap()]);
    drop(connect(two));
    // `tls.certs` are for the main address as ever; the others show those that a site there needs.
    assert_eq!(names.map(|n| shown(main, n)), [Some("a.test"), None, None, Some("set.test"), Some("idle.test")]);
    assert_eq!(names.map(|n| shown(one, n)), [None, Some("secret.test"), None, Some("set.test"), None]);
    // The certificate of `*` is for whoever asks for another name, or for none.
    assert_eq!((shown(two, "whatever.test"), shown(two, "127.0.0.1"), shown(two, "secret.test")), (Some("all.test"), Some("all.test"), Some("all.test")));

    let over = |port: u16, sni: &str, host: &str| who(&talk(handshake(port, sni, &[b"http/1.1"], None).unwrap(), &format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).to_ascii_lowercase());
    assert_eq!((over(one, "secret.test", "secret.test"), over(one, "set.test", "set.test")), ("secret".into(), "set".into()));
    assert_eq!((over(main, "a.test", "secret.test"), over(main, "a.test", "a.test")), ("404".into(), "main".into()));
    assert_eq!((over(two, "secret.test", "secret.test"), over(one, "secret.test", "a.test")), ("all".into(), "404".into()));
    // Plain HTTP is not spoken there.
    assert_eq!(ask(&mut connect(one), "secret.test"), None);
}

/// All of them have the keys of one file, and the same certificate. What was begun at one address is no
/// introduction at another.
#[test]
fn a_session_of_one_address_is_unknown_at_another() {
    let (main, one) = (free_port(), free_port());
    let pem = write_config("more-session-pem", &leaf(&["a.test"]).both());
    // 48 bytes each, in base64.
    let keys = write_config("more-session-keys", &["A", "B", "C"].map(|first| format!("{first}{}", "A".repeat(63))).join("\n"));
    let own = format!("    tls: {{ cert: {pem:?}, key: {pem:?} }}\n");
    let text = format!(
        "log: {{ access: off }}\ntls: {{ ticket_keys: {keys:?} }}\nlisten:\n  http: off\n  https: \"127.0.0.1:{main}\"\n  more: {{ one: {{ address: \"127.0.0.1:{one}\", tls: true }} }}\nsites:\n{}{}",
        site("a.test", "main", &own),
        site("a.test@one", "one", &own)
    );
    let _running = start(&write_config("more-session", &text));
    let trusting = || uniproxy_tls::client_config(uniproxy_tls::RootsChoice::DangerousInsecureSkipVerifyForTestBackends, &[b"http/1.1"]).unwrap();
    let visit = |client: &Arc<uniproxy_tls::ClientConfig>, port: u16| {
        let conn = rustls::ClientConnection::new(client.clone(), "a.test".try_into().unwrap()).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, connect(port));
        tls.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").unwrap();
        let mut said = Vec::new();
        let _ = tls.read_to_end(&mut said);
        (who(&String::from_utf8_lossy(&said).to_ascii_lowercase()), tls.conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed))
    };
    for (first, second) in [((main, "main"), (one, "one")), ((one, "one"), (main, "main"))] {
        let client = trusting();
        assert_eq!(visit(&client, first.0), (first.1.into(), false));
        assert_eq!(visit(&client, first.0), (first.1.into(), true));
        assert_eq!(visit(&client, second.0), (second.1.into(), false));
    }
}

fn check(tag: &str, text: &str) -> (bool, String) {
    let out = Command::new(BIN).arg("--check").arg("-c").arg(write_config(tag, text)).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout))
}

#[test]
fn the_check_tells_what_is_wrong_with_an_address() {
    let of = |listen: &str, sites: &str| format!("listen:\n  more:\n    x: {listen}\nsites:\n{sites}");
    let fine = site("*@x", "x", "");
    let (good, said) = check("more-check", &of("\"127.0.0.1:8099\"", &fine));
    assert!(good, "{said}");
    for (listen, sites, expected) in [
        ("\"127.0.0.1:8099\"", site("*@y", "x", ""), "listen.more.y"),
        ("{ address: \"127.0.0.1:8099\", tcp_request: [\"connection rejekt\"] }", fine.clone(), "rejekt"),
        ("{ address: \"127.0.0.1:8099\", tls: true }", site("a.example.org@x", "x", "    tls: { cert: no-such.pem, key: no-such.pem }\n"), "no-such.pem"),
    ] {
        let (good, said) = check("more-check", &of(listen, &sites));
        assert!(!good && said.contains(expected), "{expected}: {said}");
    }
    // A site that no certificate will ever be there for is told of, with the way out.
    let tls = "listen:\n  http: \"127.0.0.1:8098\"\n  more:\n    x: { address: \"127.0.0.1:8099\", tls: true }\nsites:\n";
    for (host, expected) in [("*", "нет имени"), ("a.test", "публичный центр"), ("*.example.org", "dns-01")] {
        let (good, said) = check("more-check", &format!("{tls}{}", site(&format!("{host}@x"), "x", "")));
        assert!(!good && said.contains(&format!("сайт {host}@x")) && said.contains(expected) && said.contains("tls: {cert, key}"), "{host}: {said}");
    }
    let (good, said) = check("more-check", &format!("{tls}{}", site("a.example.org@x", "x", "")));
    assert!(good, "{said}");
    // Behind a default certificate it can be reached.
    let pem = write_config("more-check-pem", &leaf(&["b.test"]).both());
    let (good, said) = check("more-check", &format!("tls: {{ default_cert: {pem:?} }}\n{tls}{}", site("a.test@x", "x", "")));
    assert!(good && said.contains("сертификат по умолчанию"), "{said}");
    // The page of statistics that everybody may see is told of here as well.
    let page = "  \"*@x\":\n    routes: [{ stats: { uri: /, public: true } }]\n";
    let (good, said) = check("more-check", &of("\":8099\"", page));
    assert!(good && said.contains("сайт *@x: страница статистики / открыта всем"), "{said}");
}

/// A haproxy.cfg with several frontends, from the importer to the clients.
#[test]
fn frontends_on_several_ports_come_across_from_haproxy() {
    let (web, inside, stats) = (free_port(), free_port(), free_port());
    let server = |name: &str| format!("http-request redirect location https://{name}/ code 302");
    let src = format!(
        "defaults\n    mode http\n\
         frontend web\n    bind 127.0.0.1:{web}\n    {}\n    default_backend none\n\
         frontend internal\n    bind 127.0.0.1:{inside}\n    acl home src 127.0.0.1\n    tcp-request connection reject unless home\n    {}\n    default_backend none\n\
         listen stats\n    bind 127.0.0.1:{stats}\n    stats enable\n    stats uri /\n    stats http-request auth unless {{ src 127.0.0.1 }}\n\
         backend none\n    server s1 127.0.0.1:9\n",
        server("web"),
        server("inside")
    );
    let made = uniproxy_import::convert(&src, "haproxy.cfg", None);
    let yaml = made.yaml.unwrap_or_else(|| panic!("{:#?}", made.diagnostics));
    let _running = start(&write_config("more-imported", &yaml));
    assert_eq!((at(web, "any.test"), at(inside, "any.test")), ("web".into(), "inside".into()));
    let mut s = connect(stats);
    s.write_all(b"GET /;csv HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    let mut said = String::new();
    s.read_to_string(&mut said).unwrap();
    let of = |name: &str| said.lines().filter(|l| l.starts_with(&format!("{name},FRONTEND,"))).count();
    assert_eq!((of("http"), of("internal"), of("stats"), of("web")), (1, 1, 1, 0), "{said}");
}
