//! `peers` under bulk load: two proxies with large tables that learn each other's tables at the
//! same moment, and a peer that asks for a table and then never reads it.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use uniproxy_peers::{Event, Role, Session};

use crate::support::{api, connect, free_port, start, write_config};

const TOKEN: &str = "a-token-of-the-tests-long-enough";
/// Entries each proxy counts before the link comes up.
const EACH: usize = 20_000;

fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read(&mut b).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            });
        }
    });
    port
}

/// A TCP relay that passes connections on to `target` only while `open` is set; otherwise it closes
/// them at once. It keeps the link between two proxies down while their tables fill up.
fn relay(target: u16, open: Arc<AtomicBool>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for c in l.incoming().flatten() {
            if !open.load(Ordering::SeqCst) {
                continue;
            }
            let Ok(up) = TcpStream::connect(("127.0.0.1", target)) else { continue };
            pipe(c.try_clone().unwrap(), up.try_clone().unwrap());
            pipe(up, c);
        }
    });
    port
}

fn pipe(mut from: TcpStream, mut to: TcpStream) {
    thread::spawn(move || {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
}

/// Config of one proxy: `members` are the addresses to use for the two names (the local one is
/// the port the proxy listens on).
fn config(me: &str, site: u16, admin: u16, members: [u16; 2], backend: u16) -> String {
    format!(
        "listen:\n  http: \"127.0.0.1:{site}\"\n  admin: \"127.0.0.1:{admin}\"\napi:\n  token: {TOKEN}\n\
         peers:\n  pp:\n    localpeer: {me}\n    members:\n      pa: {{ address: \"127.0.0.1:{}\" }}\n      pb: {{ address: \"127.0.0.1:{}\" }}\n\
         stick_tables:\n  t: {{ type: string, len: 256, size: 100k, expire: 10m, store: [\"gpc0\"], peers: pp }}\n\
         sites:\n  a.test:\n    to: [\"127.0.0.1:{backend}\"]\n    http_request:\n      - \"track-sc0 hdr(x-key) table t\"\n      - \"sc-inc-gpc0(0)\"\n",
        members[0], members[1]
    )
}

/// `n` requests on one connection, each with a key of its own that starts with `prefix`. They go
/// out in groups of 50, and the answers of a group are read before the next group.
fn burst(site: u16, prefix: &str, n: usize) {
    const GROUP: usize = 50;
    let mut s = connect(site);
    let pad = "x".repeat(180);
    let mut i = 0;
    while i < n {
        let end = (i + GROUP).min(n);
        let mut out = String::new();
        for k in i..end {
            out.push_str(&format!("GET / HTTP/1.1\r\nHost: a.test\r\nX-Key: {prefix}-{k:06}-{pad}\r\n\r\n"));
        }
        s.write_all(out.as_bytes()).unwrap();
        // They have no bodies. One read may bring several of them.
        let mut got = String::new();
        let mut b = [0u8; 4096];
        while got.matches("\r\n\r\n").count() < end - i {
            let k = s.read(&mut b).unwrap_or_else(|e| panic!("{e}; so far {got}"));
            assert!(k > 0, "the proxy closed the connection after {got}");
            got.push_str(std::str::from_utf8(&b[..k]).unwrap());
        }
        assert_eq!(got.matches("HTTP/1.1 200").count(), end - i, "{got}");
        i = end;
    }
}

/// The number of entries the proxy on `admin` holds in table `t`.
fn used(admin: u16) -> usize {
    let dump = api(admin, TOKEN, "show table t");
    let head = dump.lines().next().unwrap_or_default();
    head.split("used:").nth(1).and_then(|v| v.split(',').next()).and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

#[test]
fn two_large_tables_learned_at_the_same_moment_both_end_with_the_union() {
    let be = backend();
    let (pa, pb) = (free_port(), free_port());
    let (sa, sb) = (free_port(), free_port());
    let (ma, mb) = (free_port(), free_port());
    let open = Arc::new(AtomicBool::new(false));
    let to_b = relay(pb, open.clone());
    let to_a = relay(pa, open.clone());
    let cfg_a = write_config("bulk-a", &config("pa", sa, ma, [pa, to_b], be));
    let cfg_b = write_config("bulk-b", &config("pb", sb, mb, [to_a, pb], be));
    let _a = start(&cfg_a);
    let _b = start(&cfg_b);
    // Each fills its own table while the other is out of reach.
    let fill_b = thread::spawn(move || burst(sb, "b", EACH));
    burst(sa, "a", EACH);
    fill_b.join().unwrap();
    assert_eq!(used(ma), EACH);
    assert_eq!(used(mb), EACH);

    // Both links come up together: each side has a table to send that the other asks for.
    open.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let (x, y) = (used(ma), used(mb));
        if x == 2 * EACH && y == 2 * EACH {
            break;
        }
        assert!(Instant::now() < deadline, "after 90 s the tables hold {x} and {y} entries, not {}", 2 * EACH);
        thread::sleep(Duration::from_millis(500));
    }
}

/// A peer that asks for a table and then never reads a byte of it. Its session ends at the
/// timeout; the proxy keeps serving meanwhile.
#[test]
fn a_peer_that_never_reads_is_dropped_and_the_proxy_keeps_serving() {
    let be = backend();
    let (pa, dead) = (free_port(), free_port());
    let (sa, ma) = (free_port(), free_port());
    let cfg = write_config("silent-a", &config("pa", sa, ma, [pa, dead], be));
    let _a = start(&cfg);
    burst(sa, "a", EACH);
    let before = used(ma);

    // The stranger is named as the other member, and asks for everything.
    let mut link = connect(pa);
    link.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let mut s = Session::new(Role::Connect, "pb", "pa").unwrap();
    let mut buf = [0u8; 65536];
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut asked = false;
    while !asked {
        assert!(Instant::now() < deadline, "the handshake did not complete");
        while let Some(frame) = s.poll_output() {
            link.write_all(&frame).unwrap();
        }
        if let Ok(k) = link.read(&mut buf) {
            if k == 0 {
                panic!("the proxy closed the link during the handshake");
            }
            s.feed(&buf[..k]);
        }
        if s.is_established() && s.request_resync() {
            asked = true;
        }
    }
    while let Some(frame) = s.poll_output() {
        link.write_all(&frame).unwrap();
    }
    // From here it never reads. The proxy must close the link on its own, and still answer.
    thread::sleep(Duration::from_secs(7));
    assert_eq!(used(ma), before, "the proxy still has its table");
    burst(sa, "again", 10);
    link.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut rest = Vec::new();
    let closed = link.read_to_end(&mut rest).is_ok();
    assert!(closed, "the link should end by the proxy's timeout");
}

/// A member that has not got the whole table itself says so when it has sent what it has. It is asked
/// once: asking again at once would send the same entries round and round until it has.
#[test]
fn a_member_that_tells_a_part_is_asked_once() {
    let (pa, other) = (free_port(), free_port());
    let (sa, ma) = (free_port(), free_port());
    let _a = start(&write_config("part-a", &config("pa", sa, ma, [pa, other], backend())));

    let mut link = connect(pa);
    link.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let mut s = Session::new(Role::Connect, "pb", "pa").unwrap().with_up_to_date(false);
    let mut buf = [0u8; 65536];
    let began = Instant::now();
    let mut asked = Vec::new();
    // It is asked at the latest when the wait for a teacher of a reload would be over.
    while asked.is_empty() || asked.last().is_some_and(|last: &Instant| last.elapsed() < Duration::from_secs(3)) {
        assert!(began.elapsed() < Duration::from_secs(20), "asked {} times", asked.len());
        let mut events = s.on_tick(began.elapsed().as_millis() as u64);
        while let Some(frame) = s.poll_output() {
            link.write_all(&frame).unwrap();
        }
        match link.read(&mut buf) {
            Ok(0) => panic!("the proxy closed the link"),
            Ok(n) => events.extend(s.feed(&buf[..n])),
            Err(_) => {}
        }
        asked.extend(events.iter().filter(|e| matches!(e, Event::ResyncRequested)).map(|_| Instant::now()));
    }
    assert_eq!(asked.len(), 1);
}

/// A member given by a host name is looked up and followed: the entries of one proxy reach the
/// other, which is named `localhost` by the proxy that connects to it.
#[test]
fn a_member_given_by_a_host_name_is_followed() {
    let be = backend();
    let (pa, pb) = (free_port(), free_port());
    let (sa, sb) = (free_port(), free_port());
    let (ma, mb) = (free_port(), free_port());
    let text = |me: &str, site: u16, admin: u16, local: u16, other: String| {
        format!(
            "listen:\n  http: \"127.0.0.1:{site}\"\n  admin: \"127.0.0.1:{admin}\"\napi:\n  token: {TOKEN}\n\
             peers:\n  pp:\n    localpeer: {me}\n    members:\n      {me}: {{ address: \"127.0.0.1:{local}\" }}\n      {} : {{ address: \"{other}\" }}\n\
             stick_tables:\n  t: {{ type: string, len: 256, size: 100k, expire: 10m, store: [\"gpc0\"], peers: pp }}\n\
             sites:\n  a.test:\n    to: [\"127.0.0.1:{be}\"]\n    http_request:\n      - \"track-sc0 hdr(x-key) table t\"\n      - \"sc-inc-gpc0(0)\"\n",
            if me == "pa" { "pb" } else { "pa" }
        )
    };
    let cfg_a = write_config("named-a", &text("pa", sa, ma, pa, format!("localhost:{pb}")));
    let cfg_b = write_config("named-b", &text("pb", sb, mb, pb, format!("localhost:{pa}")));
    let _a = start(&cfg_a);
    let _b = start(&cfg_b);
    burst(sa, "n", 5);
    let deadline = Instant::now() + Duration::from_secs(30);
    while used(mb) != 5 {
        assert!(Instant::now() < deadline, "the entries did not reach the proxy that follows the name");
        thread::sleep(Duration::from_millis(200));
    }
}

/// The one that is asked for the table is there and says nothing of it. After a while another one is asked:
/// after a restart the tables would otherwise have only what is new.
#[test]
fn a_member_that_does_not_answer_does_not_keep_the_others_from_being_asked() {
    let (pa, pb, pc) = (free_port(), free_port(), free_port());
    let text = config("pa", free_port(), free_port(), [pa, pb], backend());
    let third = format!("      pc: {{ address: \"127.0.0.1:{pc}\" }}\nstick_tables:");
    let _a = start(&write_config("mute-a", &text.replace("stick_tables:", &third)));

    let began = Instant::now();
    let join = |name: &str| {
        let link = connect(pa);
        link.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        (link, Session::new(Role::Connect, name, "pa").unwrap())
    };
    // Whether it has been asked after one more turn.
    let turn = |(link, s): &mut (TcpStream, Session)| {
        let mut events = s.on_tick(began.elapsed().as_millis() as u64);
        while let Some(frame) = s.poll_output() {
            link.write_all(&frame).unwrap();
        }
        let mut buf = [0; 65536];
        match link.read(&mut buf) {
            Ok(0) => panic!("the proxy closed the link"),
            Ok(n) => events.extend(s.feed(&buf[..n])),
            Err(_) => {}
        }
        events.iter().any(|e| matches!(e, Event::ResyncRequested))
    };
    let mut mute = join("pb");
    while !turn(&mut mute) {
        assert!(began.elapsed() < Duration::from_secs(20), "the first one is not asked");
    }
    let asked = Instant::now();
    let mut other = join("pc");
    while !turn(&mut other) {
        assert!(asked.elapsed() < Duration::from_secs(15), "the second one is not asked");
        // It lives, and that is all that is known of it.
        mute.0.write_all(&[0, 4]).unwrap();
        let _ = mute.0.read(&mut [0; 4096]);
    }
}

/// A proxy that has just started, and has asked nobody yet, says to who asks that it does not know everything.
/// When it has had nobody to ask for a while, it knows what there is.
#[test]
fn a_proxy_that_has_just_started_does_not_say_that_it_knows_everything() {
    let pa = free_port();
    let _a = start(&write_config("young-a", &config("pa", free_port(), free_port(), [pa, free_port()], backend())));
    let began = Instant::now();
    let mut link = connect(pa);
    link.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let mut s = Session::new(Role::Connect, "pb", "pa").unwrap().with_up_to_date(false);
    let mut buf = [0; 65536];
    let mut turn = |s: &mut Session| {
        assert!(began.elapsed() < Duration::from_secs(30));
        let mut events = s.on_tick(began.elapsed().as_millis() as u64);
        while let Some(frame) = s.poll_output() {
            link.write_all(&frame).unwrap();
        }
        match link.read(&mut buf) {
            Ok(0) => panic!("the proxy closed the link"),
            Ok(n) => events.extend(s.feed(&buf[..n])),
            Err(_) => {}
        }
        events.into_iter().find_map(|e| if let Event::ResyncFinished { partial } = e { Some(partial) } else { None })
    };
    let mut ask = |s: &mut Session| {
        while !s.request_resync() {
            turn(s);
        }
        loop {
            if let Some(partial) = turn(s) {
                return partial;
            }
        }
    };
    assert!(ask(&mut s), "it cannot know yet");
    while ask(&mut s) {}
    assert!(began.elapsed() > Duration::from_secs(4), "{:?}", began.elapsed());
}
