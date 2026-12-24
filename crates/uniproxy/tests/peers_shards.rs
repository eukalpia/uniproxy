//! `shards` of a `peers` section: an entry goes only to the members of its shard.

use std::io::Write;
use std::thread;
use std::time::{Duration, Instant};

use uniproxy_peers::shard::{shard_with_seed, table_seed};

use crate::support::{api, connect, free_port, start, write_config};

const TOKEN: &str = "a-token-of-the-tests-long-enough";

fn backend() -> u16 {
    use std::io::Read;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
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

/// One request per key on one connection; each key is the value of `X-Key`.
fn send_keys(site: u16, keys: &[String]) {
    use std::io::Read;
    let mut s = connect(site);
    for key in keys {
        s.write_all(format!("GET / HTTP/1.1\r\nHost: a.test\r\nX-Key: {key}\r\n\r\n").as_bytes()).unwrap();
        let mut got = Vec::new();
        let mut b = [0u8; 256];
        while !got.ends_with(b"\r\n\r\n") {
            let k = s.read(&mut b).expect("an answer");
            assert!(k > 0, "the proxy closed the connection");
            got.extend_from_slice(&b[..k]);
        }
    }
}

fn used(admin: u16) -> usize {
    let dump = api(admin, TOKEN, "show table t");
    let head = dump.lines().next().unwrap_or_default();
    head.split("used:").nth(1).and_then(|v| v.split(',').next()).and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

/// `n` keys with the shard `want` in a table of `shards` shards.
fn keys_of_shard(want: u32, shards: u32, n: usize) -> Vec<String> {
    let seed = table_seed("t");
    (0..10_000).map(|i| format!("k-{i}")).filter(|k| shard_with_seed(k.as_bytes(), seed, shards) == want).take(n).collect()
}

/// A, B and C keep table `t`. A has `shards 2`; B is shard 1 and C is shard 2. What A counts with a
/// key of shard 1 goes to B only, and what it counts with a key of shard 2 goes to C only.
#[test]
fn an_entry_goes_only_to_the_members_of_its_shard() {
    let be = backend();
    let (pa, pb, pc) = (free_port(), free_port(), free_port());
    let (sa, sb, sc) = (free_port(), free_port(), free_port());
    let (ma, mb, mc) = (free_port(), free_port(), free_port());
    let config = |me: &str, site: u16, admin: u16| {
        let shard = |m: &str| match m {
            "pb" => ", shard: 1",
            "pc" => ", shard: 2",
            _ => "",
        };
        format!(
            "listen:\n  http: \"127.0.0.1:{site}\"\n  admin: \"127.0.0.1:{admin}\"\napi:\n  token: {TOKEN}\n\
             peers:\n  pp:\n    localpeer: {me}\n    shards: 2\n    members:\n      pa: {{ address: \"127.0.0.1:{}\"{} }}\n      pb: {{ address: \"127.0.0.1:{}\"{} }}\n      pc: {{ address: \"127.0.0.1:{}\"{} }}\n\
             stick_tables:\n  t: {{ type: string, len: 256, size: 10k, expire: 10m, store: [\"gpc0\"], peers: pp }}\n\
             sites:\n  a.test:\n    to: [\"127.0.0.1:{be}\"]\n    http_request:\n      - \"track-sc0 hdr(x-key) table t\"\n      - \"sc-inc-gpc0(0)\"\n",
            pa, shard("pa"), pb, shard("pb"), pc, shard("pc")
        )
    };
    let _a = start(&write_config("shard-a", &config("pa", sa, ma)));
    let _b = start(&write_config("shard-b", &config("pb", sb, mb)));
    let _c = start(&write_config("shard-c", &config("pc", sc, mc)));

    let one = keys_of_shard(1, 2, 3);
    let two = keys_of_shard(2, 2, 2);
    assert_eq!(one.len(), 3);
    assert_eq!(two.len(), 2);
    let all: Vec<String> = one.iter().chain(two.iter()).cloned().collect();
    send_keys(sa, &all);
    assert_eq!(used(ma), 5);

    let deadline = Instant::now() + Duration::from_secs(30);
    while used(mb) != 3 || used(mc) != 2 {
        assert!(Instant::now() < deadline, "B holds {} and C holds {}: want 3 and 2", used(mb), used(mc));
        thread::sleep(Duration::from_millis(200));
    }
    // What is sent is sent: no later update brings the other shard along.
    thread::sleep(Duration::from_secs(3));
    assert_eq!(used(mb), 3, "B got an entry of another shard");
    assert_eq!(used(mc), 2, "C got an entry of another shard");
}

/// A stranger from 127.0.0.2 (Linux CI only: macOS has no alias for it) is refused without TLS, and
/// one that `allow` names is not. The client is a Python one-liner that binds 127.0.0.2.
#[test]
fn a_stranger_from_127_0_0_2_gets_no_session_unless_allow_names_it() {
    let probe = std::process::Command::new("python3")
        .args(["-I", "-c", "import socket,sys; s=socket.socket(); s.bind(('127.0.0.2',0))"])
        .output();
    if !probe.map(|o| o.status.success()).unwrap_or(false) {
        eprintln!("skipped: 127.0.0.2 cannot be bound here (on macOS: sudo ifconfig lo0 alias 127.0.0.2)");
        return;
    }
    let be = backend();
    let (pa, pb_dead) = (free_port(), free_port());
    let (sa, ma) = (free_port(), free_port());
    let (pa2, sa2, ma2) = (free_port(), free_port(), free_port());
    let config = |pa: u16, site: u16, admin: u16, allow: &str| {
        format!(
            "listen:\n  http: \"127.0.0.1:{site}\"\n  admin: \"127.0.0.1:{admin}\"\napi:\n  token: {TOKEN}\n\
             peers:\n  pp:\n    localpeer: pa\n{allow}    members:\n      pa: {{ address: \"127.0.0.1:{pa}\" }}\n      pb: {{ address: \"127.0.0.1:{pb_dead}\" }}\n\
             stick_tables:\n  t: {{ type: string, len: 256, size: 10k, expire: 10m, store: [\"gpc0\"], peers: pp }}\n\
             sites:\n  a.test:\n    to: [\"127.0.0.1:{be}\"]\n    http_request:\n      - \"track-sc0 hdr(x-key) table t\"\n      - \"sc-inc-gpc0(0)\"\n"
        )
    };
    let _refusing = start(&write_config("stranger-no", &config(pa, sa, ma, "")));
    let _allowing = start(&write_config("stranger-yes", &config(pa2, sa2, ma2, "    allow: [\"127.0.0.2/32\"]\n")));
    // Wait for both peers ports to listen.
    let _ = connect(pa);
    let _ = connect(pa2);
    assert_eq!(from_127_0_0_2(pa), "EOF", "a stranger must be dropped at once");
    assert_eq!(from_127_0_0_2(pa2), "OPEN", "a listed address gets its session, which stays open");
}

/// Connects from 127.0.0.2 to port `port` and sends nothing. Answers `EOF` when the
/// proxy closes the connection at once, `OPEN` when it keeps it, and `CLOSED` on a reset.
fn from_127_0_0_2(port: u16) -> &'static str {
    let script = format!(
        "import socket\ns=socket.socket(); s.bind(('127.0.0.2',0)); s.settimeout(1.5)\ns.connect(('127.0.0.1',{port}))\ntry:\n    d=s.recv(100)\n    print('EOF' if d==b'' else 'DATA')\nexcept socket.timeout:\n    print('OPEN')\nexcept OSError:\n    print('CLOSED')\n"
    );
    let out = std::process::Command::new("python3").args(["-I", "-c", &script]).output().unwrap();
    match String::from_utf8_lossy(&out.stdout).trim() {
        "EOF" => "EOF",
        "OPEN" => "OPEN",
        "CLOSED" => "CLOSED",
        _ => "DATA",
    }
}

/// Config of one member of the three-member cluster: A has no shard, B is shard 1, C is shard 2.
fn cluster_config(me: &str, ports: [u16; 3], site: u16, admin: u16, be: u16) -> String {
    let shard = |m: &str| match m {
        "pb" => ", shard: 1",
        "pc" => ", shard: 2",
        _ => "",
    };
    format!(
        "listen:\n  http: \"127.0.0.1:{site}\"\n  admin: \"127.0.0.1:{admin}\"\napi:\n  token: {TOKEN}\n\
         peers:\n  pp:\n    localpeer: {me}\n    shards: 2\n    members:\n      pa: {{ address: \"127.0.0.1:{}\" }}\n      pb: {{ address: \"127.0.0.1:{}\"{} }}\n      pc: {{ address: \"127.0.0.1:{}\"{} }}\n\
         stick_tables:\n  t: {{ type: string, len: 256, size: 10k, expire: 10m, store: [\"gpc0\"], peers: pp }}\n\
         sites:\n  a.test:\n    to: [\"127.0.0.1:{be}\"]\n    http_request:\n      - \"track-sc0 hdr(x-key) table t\"\n      - \"sc-inc-gpc0(0)\"\n",
        ports[0], ports[1], shard("pb"), ports[2], shard("pc")
    )
}

/// A restarts with an empty table while B (shard 1) and C (shard 2) keep theirs. A must get the
/// keys of both shards back: one full answer from each shard, not from the first member only.
#[test]
fn after_a_restart_the_member_gets_every_shard_back() {
    let be = backend();
    let ports = [free_port(), free_port(), free_port()];
    let (sa, sb, sc) = (free_port(), free_port(), free_port());
    let (ma, mb, mc) = (free_port(), free_port(), free_port());
    let _b = start(&write_config("restart-b", &cluster_config("pb", ports, sb, mb, be)));
    let _c = start(&write_config("restart-c", &cluster_config("pc", ports, sc, mc, be)));
    let cfg_a = write_config("restart-a", &cluster_config("pa", ports, sa, ma, be));
    let a = start(&cfg_a);

    let one = keys_of_shard(1, 2, 3);
    let two = keys_of_shard(2, 2, 2);
    let all: Vec<String> = one.iter().chain(two.iter()).cloned().collect();
    send_keys(sa, &all);
    let deadline = Instant::now() + Duration::from_secs(30);
    while used(mb) != 3 || used(mc) != 2 {
        assert!(Instant::now() < deadline, "B holds {} and C holds {}", used(mb), used(mc));
        thread::sleep(Duration::from_millis(200));
    }

    drop(a);
    let _a = start(&cfg_a);
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let got = used(ma);
        if got == 5 {
            break;
        }
        assert!(Instant::now() < deadline, "after the restart A holds {got} entries, want 5 (both shards)");
        thread::sleep(Duration::from_millis(200));
    }
}
