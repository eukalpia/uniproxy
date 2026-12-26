//! Sockets in another network namespace, which only root can make (`as_root` of the CI); elsewhere this checks
//! nothing. It drops root, so it needs a process of its own, as nextest gives it.

use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};

use uniproxy_io::connect::{ConnectOpts, socket_for};
use uniproxy_io::netns;
use uniproxy_io::privs::{Account, Drop as DropTo, drop_privileges};
use uniproxy_io::sock::{self, ListenOpts};
use uniproxy_io::{Driver, Op};

fn ip(line: &str) {
    let done = Command::new("ip").args(line.split(' ')).output().unwrap();
    assert!(done.status.success(), "ip {line}: {done:?}");
}

/// Goes with its process, also when a check fails.
struct Named(String);

impl Named {
    fn new() -> Named {
        let name = format!("uniproxy-{}", std::process::id());
        ip(&format!("netns add {name}"));
        let it = Named(name);
        ip(&format!("-n {} link set lo up", it.0));
        it
    }
}

impl Drop for Named {
    fn drop(&mut self) {
        // (Once root is gone, the machine of the CI takes it away.)
        let _ = Command::new("ip").args(["netns", "del", &self.0]).output();
    }
}

#[test]
fn as_root_sockets_are_made_in_a_namespace_also_after_root_is_gone() {
    if uniproxy_io::effective_uid() != 0 {
        eprintln!("not root: skipped");
        return;
    }
    let named = Named::new();
    let there = Some(named.0.clone());
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let server = sock::listen(any, ListenOpts { namespace: there.clone(), ..ListenOpts::default() }).unwrap();
    let at = sock::local_addr(&server).unwrap();
    // The loopback of the other namespace is another one than ours.
    assert_eq!(TcpStream::connect(at).unwrap_err().kind(), ErrorKind::ConnectionRefused);

    netns::enter(&named.0).unwrap();
    let nobody = Account { uid: 65534, gid: 65534, name: "nobody".into() };
    drop_privileges(&DropTo { user: Some(nobody), group: Some(65534), ..DropTo::default() }).unwrap();
    assert_eq!(uniproxy_io::effective_uid(), 65534);
    // Nobody gets into another one now, and into this one everybody is let who asks for a socket.
    let opts = ConnectOpts { namespace: there.map(Into::into), ..ConnectOpts::default() };
    let mut driver = Driver::new().unwrap();
    let client = socket_for(at.into(), &opts).unwrap();
    driver.accept(&server, 1);
    driver.connect(&client, at.into(), 2);
    let (mut done, began) = (Vec::new(), Instant::now());
    while done.len() < 2 {
        assert!(began.elapsed() < Duration::from_secs(10), "{done:?}");
        driver.poll(Some(Duration::from_millis(100)), &mut done).unwrap();
    }
    assert!(done.iter().all(|c| matches!(&c.op, Op::Accept(Ok(_)) | Op::Connect(Ok(_)))), "{done:?}");
}
