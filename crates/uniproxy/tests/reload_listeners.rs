//! The ports of a master over its reloads: one that is taken out of the configuration is closed, and one that
//! comes back serves everybody.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::support::master::{Master, PATIENCE, echo, echoes, kill, wait_for};
use crate::support::{api, connect, free_port, tls, write_config};

/// Has the file say that these ports lead to `server`.
fn listen(tag: &str, ports: &[u16], server: SocketAddr) -> PathBuf {
    let mut text = "run: { hard_stop_after: 20s }\nlog: { access: off }\ntcp:\n".to_owned();
    for port in ports {
        let _ = write!(text, "  - listen: \"127.0.0.1:{port}\"\n    to: [\"{server}\"]\n    health: off\n");
    }
    write_config(tag, &text)
}

fn is_refused(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused)
}

#[test]
fn a_port_that_a_reload_removes_is_closed_and_serves_again_when_it_is_back() {
    let (server, stays, goes) = (echo(), free_port(), free_port());
    let of = |ports: &[u16]| listen("reload-removed", ports, server);
    let m = Master::start(&of(&[stays, goes]));
    // This one keeps the first worker alive all the time.
    let mut held = connect(goes);
    assert!(echoes(&mut held, b"before"));

    of(&[stays]);
    m.reload();
    let since = Instant::now();
    wait_for("the port is refused", Duration::from_secs(2), || is_refused(goes));
    assert!(echoes(&mut held, b"meanwhile"), "whoever is connected stays so");
    assert!(echoes(&mut connect(stays), b"the other port"));
    assert!(is_refused(goes), "{:?} later as well", since.elapsed());

    of(&[stays, goes]);
    m.reload();
    let served = (0..50).filter(|i: &u32| echoes(&mut connect(goes), &i.to_be_bytes())).count();
    assert_eq!(served, 50);
    assert!(echoes(&mut held, b"after"));
}

/// It was in the queue of a port that nobody will serve: it must hear so, and not wait.
#[test]
fn who_waits_at_a_port_that_is_removed_is_let_go() {
    let (server, stays, goes) = (echo(), free_port(), free_port());
    let of = |ports: &[u16]| listen("reload-queue", ports, server);
    let m = Master::start(&of(&[stays, goes]));
    let old = m.worker();
    kill("-STOP", old);
    let mut waits = connect(goes);
    of(&[stays]);
    m.reload();
    // The last one that could have served it.
    kill("-KILL", old);
    match waits.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
        other => panic!("still waiting: {other:?}"),
    }
}

/// Clients that remember HTTP/3 hear at once that there is nobody.
#[test]
fn the_socket_of_http3_is_closed_as_well() {
    let (http, https) = (free_port(), free_port());
    let pem = write_config("reload-http3-pem", &tls::leaf(&["a.test"]).both());
    let of = |http3: &str| {
        let text = format!(
            "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\", http3: {http3} }}\nlog: {{ access: off }}\nsites:\n  a.test:\n    \
             tls: {{ cert: {pem:?}, key: {pem:?} }}\n    routes:\n      - redirect: {{ to: \"https://b.test/\", code: 302 }}\n"
        );
        write_config("reload-http3", &text)
    };
    let m = Master::start(&of("on"));
    assert!(UdpSocket::bind(("127.0.0.1", https)).is_err(), "it is open");
    of("off");
    m.reload();
    wait_for("nobody has the port", PATIENCE, || UdpSocket::bind(("127.0.0.1", https)).is_ok());
    drop(connect(https));
}

/// A client of a port that nobody serves would wait for an answer that never comes.
#[test]
fn a_port_that_nobody_would_serve_is_not_opened() {
    let (http, https, peer) = (free_port(), free_port(), free_port());
    let pem = write_config("idle-ports-pem", &tls::leaf(&["b.test"]).both());
    let list = write_config("idle-ports-list", &format!("{}\n", pem.display()));
    let of = |site: &str, table: &str| {
        let text = format!(
            "listen: {{ http: \"127.0.0.1:{http}\", https: \"127.0.0.1:{https}\" }}\nlog: {{ access: off }}\ntls: {{ crt_lists: [{list:?}] }}\n\
             peers:\n  pp: {{ localpeer: here, members: {{ here: {{ address: \"127.0.0.1:{peer}\" }} }} }}\n{table}\
             sites:\n  {site}:\n    routes:\n      - redirect: {{ to: \"https://b.test/\", code: 302 }}\n"
        );
        write_config("idle-ports", &text)
    };
    let m = Master::start(&of("a.test", ""));
    drop(connect(http));
    assert_eq!([is_refused(https), is_refused(peer)], [true; 2], "{:?}", m.said());
    of("b.test", "stick_tables:\n  t: { type: ip, size: 1k, peers: pp }\n");
    m.reload();
    assert_eq!([is_refused(https), is_refused(peer)], [false; 2], "{:?}", m.said());
}

/// The old worker lives on for the clients that it has. A command that it took would be lost.
#[test]
fn commands_go_to_the_worker_that_serves() {
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    let (port, admin) = (free_port(), free_port());
    let text = format!(
        "listen: {{ admin: \"127.0.0.1:{admin}\" }}\napi: {{ token: {TOKEN} }}\nlog: {{ access: off }}\ntcp:\n  - listen: \"127.0.0.1:{port}\"\n    \
         to: [{{ addr: \"{}\", name: s1 }}]\n    health: off\n",
        echo()
    );
    let m = Master::start(&write_config("reload-admin", &text));
    let mut held = connect(port);
    assert!(echoes(&mut held, b"before"));
    m.reload();
    m.hears("graceful shutdown");
    // One that it has accepted just before it still answers.
    std::thread::sleep(Duration::from_millis(100));
    let server = format!("tcp:127.0.0.1:{port}/s1");
    for weight in 1..=50 {
        assert_eq!(api(admin, TOKEN, &format!("set weight {server} {weight}")).trim(), "");
        let said = api(admin, TOKEN, &format!("get weight {server}"));
        assert!(said.starts_with(&format!("{weight} ")), "{weight}: {said}");
    }
    assert!(echoes(&mut held, b"after"));
}

/// The address of a listener with a socket for each thread cannot become the one of a listener with one.
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[test]
fn a_reload_that_would_leave_sockets_without_a_reader_is_refused() {
    use crate::support::BIN;
    use std::process::Command;
    let port = free_port();
    let config = listen("fewer-sockets", &[port], echo());
    let m = Master::run(Command::new(BIN).arg("-c").arg(&config).args(["--threads", "4"]));
    m.hears("running worker ");
    write_config("fewer-sockets", &format!("listen: {{ admin: \"127.0.0.1:{port}\" }}\nlog: {{ access: off }}\ntcp:\n  - {{ listen: \"127.0.0.1:{}\", to: \"127.0.0.1:9\", health: off }}\n", free_port()));
    kill("-HUP", m.pid());
    m.hears("reload failed, the running worker keeps serving: 127.0.0.1:");
    let served = (0..64).filter(|i: &u32| echoes(&mut connect(port), &i.to_be_bytes())).count();
    assert_eq!(served, 64);
}

/// A container may get fewer processors while it runs. The sockets are as many as before, and the kernel
/// deals the clients out among all of them.
#[cfg(target_os = "linux")]
#[test]
fn fewer_processors_after_the_start_leave_no_socket_without_a_reader() {
    use crate::support::{BIN, master::PATIENCE as LONG};
    use std::process::Command;
    if std::thread::available_parallelism().unwrap().get() < 2 {
        return;
    }
    let port = free_port();
    let m = Master::run(Command::new(BIN).arg("-c").arg(listen("fewer-cpus", &[port], echo())));
    m.hears("running worker ");
    // The new worker inherits this from the thread that starts it.
    assert!(Command::new("taskset").args(["-cp", "0", &m.pid().to_string()]).status().unwrap().success());
    m.reload();
    wait_for("the first worker has ended", LONG, || m.times("exiting") > 0);
    let served = (0..64).filter(|i: &u32| echoes(&mut connect(port), &i.to_be_bytes())).count();
    assert_eq!(served, 64);
}
