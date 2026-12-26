//! Tests of what the machines of a section learn from each other: several of them in one thread, with
//! no sockets between them, so that each may be as slow as the test wants.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use uniproxy_api::peers::PeersShared;
use uniproxy_peers::{Role, Session};
use uniproxy_rt as rt;
use uniproxy_stick::{DataType, Key, KeyType, StickTable, TableSchema, Value};

use super::hub::{Hub, Parts, Remote};
use super::link::{frames, receive};
use super::mirror::Mirror;

/// Frames of one turn; the tables of these tests are many times larger.
const ROUND: usize = 200;
const ENTRIES: u32 = 3_000;

struct Node {
    name: &'static str,
    hub: Hub,
    table: Arc<StickTable>,
}

/// The address of the member `name` in the configuration of all.
fn address(name: &str) -> IpAddr {
    IpAddr::from([10, 0, 0, name.as_bytes()[0]])
}

/// A machine that has been up for `age`, with these other members and their shards.
fn node(name: &'static str, others: &[(&str, u32)], age: Duration, reloading: bool) -> Node {
    let schema = TableSchema {
        name: "t".into(),
        key_type: KeyType::Ip,
        key_len: 0,
        size: 100_000,
        expire: Duration::from_secs(3_600),
        nopurge: false,
        peers: true,
        data: vec![(DataType::Gpc0, None)],
        gpc_rate_len: 0,
    };
    let table = Arc::new(StickTable::new(schema, 1).unwrap());
    let shards = others.iter().map(|(_, s)| *s).max().unwrap_or(0);
    let hub = Hub::new(Parts {
        name: "pp".into(),
        local: name.into(),
        epoch: Instant::now().checked_sub(age).unwrap(),
        mirrors: vec![Mirror::new(table.clone(), false, shards).unwrap()],
        remotes: others.iter().map(|(n, _)| (n.to_string(), Remote::Fixed(SocketAddr::new(address(n), 1024)))).collect(),
        names: None,
        member_shards: others.iter().map(|(n, s)| (n.to_string(), *s)).collect(),
        listen_ip: Some(address(name)),
        tls: None,
        max_frames: ROUND,
        allow: Vec::new(),
        reloading,
        member_list: Vec::new(),
        shared: PeersShared::default(),
    });
    Node { name, hub, table }
}

impl Node {
    /// Counts something for `n` keys.
    fn count(&self, n: u32) {
        let now = self.hub.now();
        for i in 0..n {
            let key = Key::Ip(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + i)));
            self.table.lookup_or_insert(&key, now).unwrap().inc_gpc(0, now);
        }
        while self.hub.mirrors[0].push_local(now, now, 256) {}
    }

    /// How many of the first `n` keys it knows with the count they have elsewhere.
    fn knows(&self, n: u32) -> usize {
        let now = self.hub.now();
        let is_known = |i: &u32| {
            let key = Key::Ip(IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + i)));
            self.table.lookup(&key).unwrap().is_some_and(|e| e.get(DataType::Gpc0, now) == Some(Value::Uint(1)))
        };
        (0..n).filter(is_known).count()
    }
}

/// A connection between two machines: the session that each of them has.
struct Link<'a>([(&'a Node, Session, u64); 2]);

impl<'a> Link<'a> {
    /// `a` has connected to `b` from the address `from`.
    fn from(from: IpAddr, a: &'a Node, b: &'a Node) -> Link<'a> {
        let (out, one) = a.hub.session(Role::Connect, b.name, false, false).unwrap();
        let (in_, two) = b.hub.session(Role::Accept, b.name, false, false).unwrap();
        b.hub.comes_from(two, from);
        Link::begin([(a, out, one), (b, in_, two)])
    }

    fn begin(mut sides: [(&'a Node, Session, u64); 2]) -> Link<'a> {
        for (node, s, _) in &mut sides {
            s.on_tick(node.hub.now());
        }
        Link(sides)
    }

    fn new(a: &'a Node, b: &'a Node) -> Link<'a> {
        Link::from(address(a.name), a, b)
    }

    /// The old process `a` of a machine teaches the new one.
    fn handover(a: &'a Node, b: &'a Node) -> Link<'a> {
        let (out, one) = a.hub.session(Role::Connect, b.name, true, true).unwrap();
        let (in_, two) = b.hub.session(Role::Accept, b.name, true, false).unwrap();
        b.hub.comes_from(two, address(a.name));
        Link::begin([(a, out, one), (b, in_, two)])
    }

    /// Each side has one turn, and hears what the other says in it. Whether anything was said.
    fn turn(&mut self) -> bool {
        let mut said = false;
        for side in 0..2 {
            let (node, s, serial) = &mut self.0[side];
            if node.hub.superseded(s.remote_name(), *serial) {
                s.close();
            }
            let events = s.on_tick(node.hub.now());
            node.hub.handle(s, *serial, events);
            node.hub.tick_ask(s, *serial);
            let batch = frames(&node.hub, s);
            said |= !batch.is_empty() || s.more_work();
            let (node, s, serial) = &mut self.0[1 - side];
            receive(&node.hub, s, *serial, &batch);
        }
        said
    }

    fn talk(&mut self) {
        for _ in 0..10_000 {
            if !self.turn() {
                return;
            }
        }
        panic!("they talk for ever");
    }

    fn is_open(&self) -> bool {
        self.0.iter().all(|(_, s, _)| s.is_established())
    }

    /// The connection is gone.
    fn close(mut self) {
        for (node, s, serial) in &mut self.0 {
            s.close();
            let events = s.on_tick(node.hub.now());
            node.hub.handle(s, *serial, events);
            node.hub.ended(s.remote_name(), *serial);
        }
    }
}

const NEW: Duration = Duration::ZERO;
const OLD: Duration = Duration::from_secs(60);

/// `a` knows everything, but only as another machine told it: it says it to who asks for the whole table,
/// and to nobody else.
fn full_by_hearsay(others: &[(&str, u32)]) -> Node {
    let source = node("z", &[("a", 0)], OLD, false);
    source.count(ENTRIES);
    let a = node("a", others, OLD, false);
    let mut link = Link::new(&source, &a);
    link.talk();
    link.close();
    assert_eq!(a.knows(ENTRIES), ENTRIES as usize);
    a
}

#[test]
fn a_new_machine_does_not_take_the_answer_of_another_new_one_for_the_whole() {
    rt::block_on(async {
        let a = full_by_hearsay(&[("b", 0), ("c", 0), ("d", 0), ("z", 0)]);
        let others = |me: &str| ["a", "b", "c", "d"].into_iter().filter(|n| *n != me).map(|n| (n, 0)).collect::<Vec<_>>();
        let (b, c, d) = (node("b", &others("b"), NEW, false), node("c", &others("c"), NEW, false), node("d", &others("d"), NEW, false));
        // The two new ones find each other first, and neither has anything.
        let mut new_ones = Link::new(&b, &c);
        new_ones.talk();
        assert!(new_ones.is_open() && !b.hub.is_up_to_date("") && !c.hub.is_up_to_date(""));

        // The slow one is there at last. While it still tells `c`, `d` comes and asks `c`.
        let mut slow = Link::new(&a, &c);
        for _ in 0..4 {
            slow.turn();
        }
        let part = c.knows(ENTRIES);
        assert!(part > 0 && part < ENTRIES as usize, "{part}");
        let mut late = Link::new(&d, &c);
        late.talk();
        assert!(!d.hub.is_up_to_date(""), "it was told a part");
        slow.talk();
        assert!(c.hub.is_up_to_date("") && c.knows(ENTRIES) == ENTRIES as usize);

        for new in [&b, &d] {
            let mut slow = Link::new(new, &a);
            slow.talk();
            assert!(new.hub.is_up_to_date(""));
            assert_eq!(new.knows(ENTRIES), ENTRIES as usize, "{}", new.name);
        }
    });
}

#[test]
fn a_machine_gets_the_whole_of_its_shard_before_the_answer_ends() {
    rt::block_on(async {
        // `b` has one shard of two hundred: `a` passes over hundreds of entries for one that it sends.
        let a = node("a", &[("b", 1), ("c", 200)], OLD, false);
        a.count(ENTRIES);
        let store = a.hub.mirrors[0].store.lock().unwrap().clone();
        let of_b = |i: &u32| store.shard_of(&(0x0b00_0000 + i).to_be_bytes()) == 1;
        let wanted = (0..ENTRIES).filter(of_b).count();
        let b = node("b", &[("a", 0), ("c", 200)], NEW, false);
        let mut link = Link::new(&b, &a);
        while !b.hub.is_up_to_date("") {
            assert!(link.turn(), "the answer never ends");
        }
        assert!(wanted > 5);
        assert_eq!(b.knows(ENTRIES), wanted);
    });
}

#[test]
fn a_reload_gives_all_entries_and_tells_if_they_are_all_there_are() {
    rt::block_on(async {
        let others = [("b", 0), ("c", 0)];
        for (age, has_all) in [(OLD, true), (NEW, false)] {
            let old = node("a", &others, age, false);
            old.count(ENTRIES);
            assert_eq!(old.hub.is_up_to_date(""), has_all);
            let new = node("a", &others, NEW, true);
            let mut link = Link::handover(&old, &new);
            link.talk();
            assert!(!link.0[0].1.is_teaching(), "the new process has confirmed the end");
            assert_eq!(new.knows(ENTRIES), ENTRIES as usize);
            assert_eq!(new.hub.is_up_to_date(""), has_all);
        }
    });
}

#[test]
fn who_has_nobody_to_ask_for_a_while_has_what_there_is() {
    rt::block_on(async {
        let secs = Duration::from_secs;
        for (age, reloading, others, expected) in [
            (secs(3), false, &[("b", 0)][..], false),
            (secs(6), false, &[("b", 0)], true),
            (secs(6), true, &[("b", 0)], false),
            (secs(11), true, &[("b", 0)], true),
            (secs(0), false, &[], true),
            (secs(3), true, &[], false),
        ] {
            assert_eq!(node("a", others, age, reloading).hub.is_up_to_date(""), expected, "{age:?} {reloading} {others:?}");
        }
        // One that is asked and goes away has not answered.
        let (a, b) = (node("a", &[("b", 0)], secs(3), false), node("b", &[("a", 0)], OLD, false));
        b.count(ENTRIES);
        let mut link = Link::new(&a, &b);
        for _ in 0..4 {
            link.turn();
        }
        assert!(!a.hub.is_up_to_date(""));
        link.close();
        assert!(!a.hub.is_up_to_date(""));
    });
}

#[test]
fn a_session_with_a_member_at_its_address_is_not_given_up_for_one_from_elsewhere() {
    rt::block_on(async {
        let elsewhere = IpAddr::from([192, 0, 2, 1]);
        let (a, b) = (node("a", &[("b", 0)], OLD, false), node("b", &[("a", 0)], OLD, false));
        let mut own = Link::new(&b, &a);
        own.talk();
        assert!(own.is_open());
        let mut other = Link::from(elsewhere, &b, &a);
        other.turn();
        assert!(!other.is_open());
        assert!(!a.hub.superseded("b", own.0[1].2), "the session at the member's address stays");
        // A new connection from the same address takes the place, as ever: the member has started again.
        let b = node("b", &[("a", 0)], NEW, false);
        let mut again = Link::new(&b, &a);
        again.turn();
        assert!(a.hub.superseded("b", own.0[1].2));

        // Behind a NAT no connection comes from the member's address: the last one counts.
        let (a, b) = (node("a", &[("b", 0)], OLD, false), node("b", &[("a", 0)], OLD, false));
        let mut first = Link::from(elsewhere, &b, &a);
        first.talk();
        assert!(first.is_open());
        let b = node("b", &[("a", 0)], NEW, false);
        let mut second = Link::from(elsewhere, &b, &a);
        second.talk();
        assert!(second.is_open() && a.hub.superseded("b", first.0[1].2));
        // One from the member's own address is taken instead of it.
        let b = node("b", &[("a", 0)], NEW, false);
        let mut own = Link::new(&b, &a);
        own.turn();
        assert!(a.hub.superseded("b", second.0[1].2));
    });
}

/// What the count of the first key is.
fn first(node: &Node) -> Option<Value> {
    let now = node.hub.now();
    node.table.lookup(&Key::Ip(IpAddr::from([11, 0, 0, 0]))).unwrap().and_then(|e| e.get(DataType::Gpc0, now))
}

#[test]
fn nobody_is_told_again_what_it_has_said_itself() {
    rt::block_on(async {
        // Both are new, so each asks the other for all that it knows.
        let (a, b) = (node("a", &[("b", 0)], NEW, false), node("b", &[("a", 0)], NEW, false));
        a.count(1);
        let mut link = Link::new(&b, &a);
        while first(&b).is_none() {
            assert!(link.turn());
        }
        // `a` counts on, and the news of it are not on their way yet.
        let now = a.hub.now();
        let entry = a.table.lookup(&Key::Ip(IpAddr::from([11, 0, 0, 0]))).unwrap().unwrap();
        entry.inc_gpc(0, now);
        link.talk();
        assert_eq!(first(&a), Some(Value::Uint(2)));
        a.count(1);
        link.talk();
        assert_eq!((first(&a), first(&b)), (Some(Value::Uint(3)), Some(Value::Uint(3))));
        link.close();

        // One that has started again has forgotten what it said.
        let a = node("a", &[("b", 0)], NEW, false);
        let mut link = Link::new(&b, &a);
        link.talk();
        assert_eq!(first(&a), Some(Value::Uint(3)));
    });
}

/// Both count for one key, and what the one says replaces what the other has not told yet, in the copy for the peers or
/// before it is there. That does not go back as news.
#[test]
fn news_that_were_replaced_before_they_were_told_are_none() {
    rt::block_on(async {
        for in_the_copy in [true, false] {
            let (a, b) = (node("a", &[("b", 0)], OLD, false), node("b", &[("a", 0)], OLD, false));
            let mut link = Link::new(&b, &a);
            link.talk();
            let count = |node: &Node, times: u32| {
                let key = Key::Ip(IpAddr::from([11, 0, 0, 0]));
                (0..times).for_each(|_| _ = node.table.lookup_or_insert(&key, node.hub.now()).unwrap().inc_gpc(0, node.hub.now()));
            };
            let push = |node: &Node| while node.hub.mirrors[0].push_local(node.hub.now(), node.hub.now(), 256) {};
            count(&b, 3);
            push(&b);
            count(&a, 1);
            if in_the_copy {
                push(&a);
            }
            // `b` counts on after it has told what it had.
            count(&b, 4);
            link.turn();
            push(&a);
            link.talk();
            assert_eq!(first(&b), Some(Value::Uint(7)), "in the copy: {in_the_copy}");
            push(&b);
            link.talk();
            assert_eq!((first(&a), first(&b)), (Some(Value::Uint(7)), Some(Value::Uint(7))));
            // The next one of `a` is told as ever.
            count(&a, 1);
            push(&a);
            link.talk();
            assert_eq!(first(&b), Some(Value::Uint(8)));
        }
    });
}

#[test]
fn our_own_name_is_for_whom_the_port_is_near() {
    rt::block_on(async {
        let ip = |text: &str| text.parse::<IpAddr>().ok();
        let mut a = node("a", &[("b", 0)], NEW, false);
        for (listens, own, others) in [
            ("10.0.0.97", &["10.0.0.97", "::ffff:10.0.0.97"][..], &["127.0.0.1", "10.0.0.98", "::1"][..]),
            ("0.0.0.0", &["127.0.0.1"], &["10.0.0.97", "0.0.0.0"]),
            ("::", &["::1", "127.0.0.1", "::ffff:127.0.0.1"], &["::", "10.0.0.97"]),
            ("127.0.0.1", &["127.0.0.1"], &["10.0.0.97"]),
        ] {
            a.hub.listen_ip = ip(listens);
            assert!(own.iter().all(|o| a.hub.is_self(ip(o))), "{listens}");
            assert!(!others.iter().any(|o| a.hub.is_self(ip(o))), "{listens}");
        }
        a.hub.listen_ip = None;
        assert!(!a.hub.is_self(ip("127.0.0.1")) && !a.hub.is_self(None), "it listens nowhere");
    });
}

/// Somebody of this machine teaches a process that no reload has started: what it says is taken, and the others are
/// asked all the same.
#[test]
fn without_a_reload_our_own_name_does_not_answer_for_the_others() {
    rt::block_on(async {
        let others = [("b", 0)];
        let (old, new) = (node("a", &others, OLD, false), node("a", &others, NEW, false));
        old.count(1);
        let mut link = Link::handover(&old, &new);
        link.talk();
        assert!(first(&new).is_some() && !new.hub.is_up_to_date(""));
        let b = node("b", &[("a", 0)], OLD, false);
        b.count(ENTRIES);
        let mut link = Link::new(&new, &b);
        link.talk();
        assert!(new.hub.is_up_to_date("") && new.knows(ENTRIES) == ENTRIES as usize);
    });
}

#[test]
fn who_has_counted_for_long_is_not_told_what_others_remember_of_it() {
    rt::block_on(async {
        let (a, b) = (node("a", &[("b", 0)], OLD, false), node("b", &[("a", 0)], OLD, false));
        a.count(1);
        let mut link = Link::new(&b, &a);
        link.talk();
        link.close();
        // They have lost each other for a while, and both go on.
        let entry = a.table.lookup(&Key::Ip(IpAddr::from([11, 0, 0, 0]))).unwrap().unwrap();
        entry.inc_gpc(0, a.hub.now());
        let mut link = Link::new(&b, &a);
        link.talk();
        assert_eq!(first(&a), Some(Value::Uint(2)));
    });
}
