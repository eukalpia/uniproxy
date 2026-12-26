//! The sockets of VRRP between two network namespaces, which only root can make (`as_root` of the CI);
//! elsewhere this checks nothing. `ip` lays the cable between them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::mpsc::{Receiver as Said, Sender as Say, channel};
use std::time::{Duration, Instant};

use uniproxy_io::vrrp::{Addresses, Announcer, Assigned, Interface, Packet, Receiver, Sender, interface, own_address};

const VRRP: u8 = 112;
const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);
const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x12);

fn ip(line: &str) {
    let done = Command::new("ip").args(line.split(' ')).output().unwrap();
    assert!(done.status.success(), "ip {line}: {done:?}");
}

/// This thread, and whom it starts, have a network of their own from now on. Returns its number.
fn own_network() -> i32 {
    // SAFETY: both take numbers only.
    unsafe {
        assert_eq!(libc::unshare(libc::CLONE_NEWNET), 0);
        libc::gettid()
    }
}

/// The address of this machine there, as soon as the system has made sure of it.
fn own(name: &str, v6: bool) -> IpAddr {
    let index = interface(name).unwrap().index;
    let mut addresses = Addresses::open().unwrap();
    let began = Instant::now();
    loop {
        if let Some(own) = own_address(&addresses.list(index, v6).unwrap(), v6, &[]) {
            return own;
        }
        assert!(began.elapsed() < Duration::from_secs(20), "{:?}", addresses.list(index, v6));
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits until the system has noticed whether there is something at the other end.
fn until(name: &str, up: bool) -> Interface {
    let began = Instant::now();
    loop {
        let now = interface(name).unwrap();
        if now.up == up {
            return now;
        }
        assert!(began.elapsed() < Duration::from_secs(10), "{now:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn receive(from: &Receiver, buf: &mut [u8]) -> Packet {
    let began = Instant::now();
    loop {
        if let Some(packet) = from.receive(buf).unwrap() {
            return packet;
        }
        assert!(began.elapsed() < Duration::from_secs(10), "nothing has come");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The other machine: says that it listens, and then what it has heard.
fn other(number: Say<i32>, cable: Said<()>, ready: Say<()>) {
    number.send(own_network()).unwrap();
    cable.recv().unwrap();
    ip("addr add 10.9.0.2/24 dev vb");
    ip("link set vb up");
    let index = interface("vb").unwrap().index;
    let v4 = Receiver::open("vb", index, GROUP.into(), VRRP).unwrap();
    let v6 = Receiver::open("vb", index, GROUP_V6.into(), VRRP).unwrap();
    ready.send(()).unwrap();
    let mut buf = [0; 100];
    let Packet::V4 { len } = receive(&v4, &mut buf) else { panic!() };
    // Its header, of which the TTL and both addresses count.
    assert_eq!((len, buf[8], buf[9]), (25, 255, VRRP));
    assert_eq!(buf[12..25], *b"\x0a\x09\x00\x01\xe0\x00\x00\x12hello");
    let Packet::V6 { len, from, to, hops } = receive(&v6, &mut buf) else { panic!() };
    assert_eq!((&buf[..len], to, hops), (&b"hello"[..], GROUP_V6, 255));
    assert!(from.is_unicast_link_local(), "{from}");
    assert_eq!(v4.receive(&mut buf).unwrap(), None);
    ready.send(()).unwrap();
    // With this thread its network goes, and with that the cable: not before the other one has ended.
    let _ = cable.recv();
}

#[test]
fn as_root_addresses_and_packets_of_vrrp_go_through_the_system() {
    if uniproxy_io::effective_uid() != 0 {
        eprintln!("not root: skipped");
        return;
    }
    let ((number, its_number), (cable, its_cable), (ready, is_ready)) = (channel(), channel(), channel());
    let far = std::thread::spawn(move || other(number, its_cable, ready));
    let near = std::thread::spawn(move || {
        own_network();
        let number = its_number.recv().unwrap();
        ip("link add va type veth peer name vb");
        ip(&format!("link set vb netns {number}"));
        ip("addr add 10.9.0.1/24 dev va");
        ip("link set va up");
        until("va", false); // the other end is not switched on
        cable.send(()).unwrap();
        is_ready.recv().unwrap();
        let va = until("va", true);
        assert!(va.mac.is_some_and(|mac| mac != [0; 6]), "{va:?}");
        assert!(interface("nosuch").is_err());

        // Packets.
        let (v4, v6) = (own("va", false), own("va", true));
        assert_eq!(v4, IpAddr::from([10, 9, 0, 1]));
        Sender::open("va", va.index, v4, VRRP).unwrap().send(GROUP.into(), b"hello").unwrap();
        Sender::open("va", va.index, v6, VRRP).unwrap().send(GROUP_V6.into(), b"hello").unwrap();
        is_ready.recv().unwrap();
        // (What they say is tested where it is written.)
        Announcer::open("va", va.index, v4).unwrap().arp(&[0; 28]).unwrap();
        Announcer::open("va", va.index, v6).unwrap().neighbours(&[136; 32]).unwrap();

        // Addresses.
        let mut addresses = Addresses::open().unwrap();
        addresses.may_change(va.index).unwrap();
        for (shared, prefix) in [(IpAddr::from([10, 9, 0, 100]), 24), ("fe80::64".parse().unwrap(), 64)] {
            let has = |addresses: &mut Addresses| -> Option<Assigned> { addresses.list(va.index, shared.is_ipv6()).unwrap().into_iter().find(|a| a.ip == shared) };
            assert_eq!(has(&mut addresses), None);
            for _ in 0..2 {
                addresses.put(va.index, shared, prefix, 100).unwrap();
                let a = has(&mut addresses).unwrap();
                assert!(a.usable && a.prefix == prefix && a.seconds.is_some_and(|s| (90..=100).contains(&s)), "{a:?}");
            }
            for _ in 0..2 {
                addresses.remove(va.index, shared, prefix).unwrap();
                assert_eq!(has(&mut addresses), None);
            }
            // Nobody renews it.
            addresses.put(va.index, shared, prefix, 2).unwrap();
            let began = Instant::now();
            while has(&mut addresses).is_some() {
                assert!(began.elapsed() < Duration::from_secs(10), "it is still there");
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(began.elapsed() > Duration::from_secs(1), "{:?}", began.elapsed());
        }
        let own = addresses.list(va.index, false).unwrap();
        assert_eq!(own.iter().map(|a| (a.ip, a.seconds)).collect::<Vec<_>>(), [(v4, None)]);
    });
    near.join().unwrap();
    far.join().unwrap();
}
