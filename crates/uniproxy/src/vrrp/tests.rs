//! The thread with a network that exists only here, and with real processes as workers.

use std::collections::HashSet;
use std::io;
use std::process::{Child, Command};

use uniproxy_vrrp::Look;
use uniproxy_vrrp::packet::{Sum, TTL, build, group};

use super::*;

const SHARED: &str = "10.0.0.100";

#[derive(Default)]
struct Seen {
    addresses: HashSet<IpAddr>,
    /// The priorities of what was sent.
    sent: Vec<u8>,
    said: Vec<String>,
    /// What comes from another machine.
    comes: Vec<(Envelope, Vec<u8>)>,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Seen>>);

impl Fake {
    fn seen<T>(&self, look: impl FnOnce(&mut Seen) -> T) -> T {
        look(&mut self.0.lock().unwrap())
    }

    fn has(&self) -> bool {
        self.seen(|s| s.addresses.contains(&SHARED.parse().unwrap()))
    }

    /// Another machine is the master, with this priority.
    fn hears(&self, priority: u8) {
        let e = Envelope { from: [10, 0, 0, 9].into(), to: group(false), ttl: TTL };
        let bytes = build(51, priority, Every::new(Duration::from_millis(50)).unwrap(), [SHARED.parse().unwrap()].into_iter(), e.from, e.to, Sum::WithHeader);
        self.seen(|s| s.comes.push((e, bytes)));
    }
}

impl World for Fake {
    fn look(&mut self, _: &str, _: bool, _: &[IpAddr]) -> io::Result<Look> {
        Ok(Look { up: true, own: Some([10, 0, 0, 1].into()) })
    }

    fn send(&mut self, _: &str, _: IpAddr, message: &[u8]) -> io::Result<()> {
        self.seen(|s| s.sent.push(message[2]));
        Ok(())
    }

    fn put(&mut self, _: &str, address: Shared, _: u32) -> io::Result<()> {
        self.seen(|s| s.addresses.insert(address.ip));
        Ok(())
    }

    fn remove(&mut self, _: &str, address: Shared) -> io::Result<()> {
        self.seen(|s| s.addresses.remove(&address.ip));
        Ok(())
    }

    fn announce(&mut self, _: &str, _: IpAddr) -> io::Result<()> {
        Ok(())
    }

    fn say(&mut self, line: String) {
        self.seen(|s| s.said.push(line));
    }
}

impl Ground for Fake {
    fn take(&mut self, _: Instant) -> Option<(Arc<str>, Envelope, Vec<u8>)> {
        self.seen(|s| s.comes.pop()).map(|(e, message)| ("eth0".into(), e, message))
    }

    fn sockets(&self, now: Instant) -> (Vec<BorrowedFd<'_>>, Option<Instant>) {
        (Vec::new(), Some(now + Duration::from_millis(5)))
    }

    fn keep(&mut self, _: &[Section]) {}
}

/// A process that lives until it is dropped.
struct Alive(Child);

impl Alive {
    fn new() -> Alive {
        Alive(Command::new("sleep").arg("600").spawn().unwrap())
    }
}

impl Drop for Alive {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn until(what: &str, mut holds: impl FnMut() -> bool) -> Duration {
    let began = Instant::now();
    while !holds() {
        assert!(began.elapsed() < Duration::from_secs(20), "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
    began.elapsed()
}

/// A thread with one section, which has a worker.
fn started(worker: Option<&Alive>) -> (Fake, Control, Arc<Board>) {
    let text = "vrrp:\n  web: { interface: eth0, id: 51, addresses: [\"10.0.0.100/24\"], every: 50ms, down_after: 300ms }\nsites:\n  a.test:\n    to: a:1\n";
    let config = uniproxy_config::from_yaml(text, "t.yaml").unwrap();
    let (fake, board) = (Fake::default(), Arc::new(Board::new().unwrap()));
    let (control, _) = start(fake.clone(), board.clone()).unwrap();
    control.order(Order::Sections(config.vrrp.iter().map(|v| section(v).unwrap()).collect()));
    worker.into_iter().for_each(|w| control.order(Order::Worker(w.0.id())));
    (fake, control, board)
}

#[test]
fn the_address_comes_with_a_worker_and_goes_with_it() {
    let (fake, control, _board) = started(None);
    std::thread::sleep(Duration::from_millis(600));
    assert!(!fake.has() && fake.seen(|s| s.sent.is_empty()), "nobody serves yet");
    let worker = Alive::new();
    control.order(Order::Worker(worker.0.id()));
    until("the address does not come", || fake.has());
    drop(worker);
    let gone = until("the address stays", || !fake.has());
    assert!(gone >= Duration::from_millis(100), "a worker may be replaced in the meantime: {gone:?}");
    assert_eq!(fake.seen(|s| s.sent.last().copied()), Some(0), "the others are told");
    let next = Alive::new();
    control.order(Order::Worker(next.0.id()));
    until("the address does not come back", || fake.has());
    control.wait(Order::Stop, Duration::from_secs(20));
}

#[test]
fn whoever_leaves_waits_for_another_machine() {
    let worker = Alive::new();
    let (fake, control, _board) = started(Some(&worker));
    until("the address does not come", || fake.has());
    let (from, had) = (fake.clone(), fake.clone());
    let other = std::thread::spawn(move || {
        until("nobody says that it leaves", || from.seen(|s| s.sent.last() == Some(&0)));
        assert!(had.has(), "it still serves");
        from.hears(1);
    });
    control.wait(Order::Leave, Duration::from_secs(20));
    other.join().unwrap();
    assert!(!fake.has());
    let said = fake.seen(|s| s.said.join("\n"));
    assert!(said.contains("10.0.0.9 has taken over"), "{said}");
}

#[test]
fn whoever_leaves_alone_or_in_a_hurry_does_not_wait_for_long() {
    let worker = Alive::new();
    for order in [Order::Leave, Order::Stop] {
        let (fake, control, _board) = started(Some(&worker));
        until("the address does not come", || fake.has());
        control.wait(order, Duration::from_secs(20));
        assert!(!fake.has());
        // It does not begin again.
        std::thread::sleep(Duration::from_millis(400));
        assert!(!fake.has());
    }
}

/// Nothing goes on when the process has no use for it any more.
#[test]
fn the_thread_ends_with_its_owner() {
    let worker = Alive::new();
    let (fake, board) = (Fake::default(), Arc::new(Board::new().unwrap()));
    let sections = vec![section(&uniproxy_config::from_yaml("vrrp:\n  web: { interface: eth0, id: 51, addresses: [\"10.0.0.100/24\"], every: 50ms, down_after: 300ms }\nsites:\n  a.test:\n    to: a:1\n", "t.yaml").unwrap().vrrp[0]).unwrap()];
    let mut vrrp = Vrrp::default();
    vrrp.running = Some(start(fake.clone(), board).unwrap());
    vrrp.apply(Plan(sections));
    vrrp.serves(worker.0.id());
    until("the address does not come", || fake.has());
    vrrp.tend();
    assert!(!vrrp.running.as_ref().unwrap().1.is_finished());
    drop(vrrp);
    assert!(!fake.has());
    assert_eq!(Arc::strong_count(&fake.0), 1, "the thread has dropped what it had");
}

#[test]
fn the_workers_can_read_how_it_is() {
    let worker = Alive::new();
    let (fake, control, board) = started(Some(&worker));
    until("the address does not come", || fake.has());
    let file = board.reader().unwrap();
    let read = || VrrpState::from_text(&file.read().unwrap_or_default()).sections.pop();
    until("the state is not there", || read().is_some_and(|s| s.phase == "master" && s.sent > 3));
    let s = read().unwrap();
    assert_eq!((s.name.as_str(), s.interface.as_str(), s.id, s.priority, s.addresses.join(",").as_str(), s.taken), ("web", "eth0", 51, 100, "10.0.0.100/24", 1));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    assert!((now - 60..=now).contains(&s.since), "{} at {now}", s.since);
    fake.hears(200);
    until("the other one is not shown", || read().is_some_and(|s| s.phase == "backup" && s.master == Some(("10.0.0.9".into(), 200))));
    control.wait(Order::Stop, Duration::from_secs(20));
}

#[test]
fn a_shared_address_is_known_as_one() {
    let text = "vrrp:\n  web: { interface: eth0, id: 51, addresses: [\"10.0.0.100/24\"] }\nsites:\n  a.test:\n    to: a:1\n";
    let config = uniproxy_config::from_yaml(text, "t.yaml").unwrap();
    assert!(is_shared(&config, SHARED.parse().unwrap()));
    assert!(!is_shared(&config, "10.0.0.1".parse().unwrap()));
}

/// Here it cannot work, and that is said before anything else happens.
#[cfg(not(target_os = "linux"))]
#[test]
fn elsewhere_it_is_refused() {
    let text = "vrrp:\n  web: { interface: lo0, id: 51, addresses: [\"10.0.0.100/24\"] }\nsites:\n  a.test:\n    to: a:1\n";
    let config = uniproxy_config::from_yaml(text, "t.yaml").unwrap();
    let mut vrrp = Vrrp::default();
    let wanted = "vrrp: only Linux can share addresses with other machines";
    assert_eq!(vrrp.prepare(&config).err().as_deref(), Some(wanted));
    assert_eq!(check(&config).unwrap_err(), wanted);
    assert!(vrrp.env(&Plan(Vec::new())).is_none());
}
