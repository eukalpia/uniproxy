//! Who gets a place that is free: the first in line who can use it. By hand for the cases that matter,
//! and against a model for all others.

use std::cell::Cell;
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use uniproxy_core::lb::{AdminState, Algo, HashMethod, HashOptions, Lease, Meant, PickError, Picker, Pool, PoolOptions, Server, ServerSpec, Stay};
use uniproxy_rt::{self as rt, Runtime};
use uniproxy_rules::Priority;

pub(crate) const LONG: Duration = Duration::from_secs(3600);

pub(crate) fn addr(i: usize) -> SocketAddr {
    SocketAddr::from(([10, 0, 0, 1], 8000 + i as u16))
}

pub(crate) fn ip() -> IpAddr {
    IpAddr::from([192, 0, 2, 1])
}

pub(crate) fn pool(limits: &[u32]) -> Arc<Pool> {
    let specs = limits.iter().enumerate().map(|(i, &m)| ServerSpec { max_connections: Some(m), ..ServerSpec::new(addr(i)) });
    Pool::with_limits(specs.collect(), Algo::RoundRobin)
}

#[derive(Default)]
struct Bell(AtomicBool);

impl Wake for Bell {
    fn wake(self: Arc<Self>) {
        self.0.store(true, SeqCst);
    }
}

/// What a request has got in the end: a place, or `None` when the balancer is to choose.
type Answer = Result<Option<Lease>, PickError>;

/// A request that is polled by hand, so that the test says when it runs.
pub(crate) struct Asks {
    future: Pin<Box<dyn Future<Output = Answer>>>,
    bell: Arc<Bell>,
}

impl Asks {
    pub(crate) fn new(future: impl Future<Output = Answer> + 'static) -> Asks {
        Asks { future: Box::pin(future), bell: Arc::default() }
    }

    /// For any server but those at the places `avoid`.
    pub(crate) fn any(pool: &Arc<Pool>, avoid: &[usize]) -> Asks {
        Asks::any_with(pool, avoid, Priority::default())
    }

    pub(crate) fn any_with(pool: &Arc<Pool>, avoid: &[usize], priority: Priority) -> Asks {
        let (picker, avoid) = (pool.picker(0), avoid.iter().map(|&i| pool.servers()[i].number()).collect::<Vec<_>>());
        Asks::new(async move { picker.pick_wait(ip(), &avoid, Stay { limit: LONG, priority }).await.map(Some) })
    }

    /// For the server at the place `i` and no other.
    pub(crate) fn one(pool: &Arc<Pool>, i: usize) -> Asks {
        Asks::one_with(pool, i, Priority::default())
    }

    pub(crate) fn one_with(pool: &Arc<Pool>, i: usize, priority: Priority) -> Asks {
        let (picker, number) = (pool.picker(0), pool.servers()[i].number());
        Asks::new(async move {
            let Some(seat) = picker.find(Meant::Number(number), &[], false) else { return Ok(None) };
            picker.wait_for(&seat, false, Stay { limit: LONG, priority }).await
        })
    }

    pub(crate) fn is_woken(&self) -> bool {
        self.bell.0.load(SeqCst)
    }

    pub(crate) fn poll(&mut self) -> Option<Answer> {
        self.bell.0.store(false, SeqCst);
        match self.future.as_mut().poll(&mut Context::from_waker(&Waker::from(self.bell.clone()))) {
            Poll::Ready(answer) => Some(answer),
            Poll::Pending => None,
        }
    }

    /// It has to wait.
    pub(crate) fn waits(mut self) -> Asks {
        assert!(self.poll().is_none(), "there is nothing to wait for");
        self
    }

    /// It has been woken, and this is the server that it has got.
    #[track_caller]
    pub(crate) fn got(&mut self) -> Lease {
        assert!(self.is_woken(), "nobody has woken it");
        match self.poll() {
            Some(Ok(Some(lease))) => lease,
            Some(_) => panic!("no place"),
            None => panic!("woken for nothing"),
        }
    }
}

/// The client of a request that was woken has gone before the request could run.
#[test]
fn the_place_of_one_who_has_left_goes_to_the_next() {
    rt::block_on(async {
        let p = pool(&[1]);
        let held = p.picker(0).pick(ip(), &[]).unwrap();
        let (first, second, mut third) = (Asks::any(&p, &[]).waits(), Asks::any(&p, &[]).waits(), Asks::any(&p, &[]).waits());
        drop(held);
        assert!(first.is_woken());
        drop(second);
        drop(first);
        assert_eq!(third.got().index(), 0);
        assert_eq!((p.queued(), p.servers()[0].active()), (0, 0));
    });
}

/// A server that drains keeps those who are meant for it: its places are no use to the others, who may
/// have waited longer.
#[test]
fn a_place_on_a_server_that_drains_goes_to_those_who_are_meant_for_it() {
    rt::block_on(async {
        let leave: [fn(&Server); 3] = [|s| s.set_admin_state(AdminState::Drain), |s| s.set_weight(0), |s| s.set_stopping(true)];
        for leave in leave {
            let p = pool(&[1, 1]);
            let picker = p.picker(0);
            let (a, b) = (picker.pick(ip(), &[]).unwrap(), picker.pick(ip(), &[]).unwrap());
            assert_eq!((a.index(), b.index()), (0, 1));
            leave(&p.servers()[0]);
            let any = Asks::any(&p, &[]).waits();
            let mut own = Asks::one(&p, 0).waits();
            drop(a);
            assert_eq!(own.got().index(), 0);
            assert!(!any.is_woken());
        }
    });
}

/// The first in line has failed on this server, and wants another one.
#[test]
fn a_place_goes_past_one_who_avoids_the_server() {
    rt::block_on(async {
        let p = pool(&[1, 1]);
        let picker = p.picker(0);
        let (a, b) = (picker.pick(ip(), &[]).unwrap(), picker.pick(ip(), &[]).unwrap());
        let (mut first, mut second) = (Asks::any(&p, &[0]).waits(), Asks::any(&p, &[]).waits());
        drop(a);
        assert_eq!(second.got().index(), 0);
        assert!(!first.is_woken());
        drop(b);
        assert_eq!(first.got().index(), 1);
    });
}

/// Backups are for those who have no other server left.
#[test]
fn a_place_on_a_backup_goes_to_one_who_has_no_primary_left() {
    rt::block_on(async {
        let spec = |i, backup| ServerSpec { max_connections: Some(1), backup, ..ServerSpec::new(addr(i)) };
        let p = Pool::with_limits(vec![spec(0, false), spec(1, true)], Algo::RoundRobin);
        let picker = p.picker(0);
        let (_primary, backup) = (picker.pick(ip(), &[]).unwrap(), picker.pick(ip(), &[p.servers()[0].number()]).unwrap());
        assert_eq!(backup.index(), 1);
        let (first, mut second) = (Asks::any(&p, &[]).waits(), Asks::any(&p, &[0]).waits());
        drop(backup);
        assert_eq!(second.got().index(), 1);
        assert!(!first.is_woken());
    });
}

/// One that comes in the moment in which a place gets free is behind those who have waited for it.
#[test]
fn a_new_request_does_not_overtake_those_in_line() {
    rt::block_on(async {
        let p = pool(&[1]);
        let picker = p.picker(0);
        let held = picker.pick(ip(), &[]).unwrap();
        let mut first = Asks::any(&p, &[]).waits();
        drop(held);
        let mut second = Asks::any(&p, &[]).waits();
        assert!(picker.pick(ip(), &[]).is_none(), "nor does one that would not wait");
        assert!(picker.pick_again(p.servers()[0].number(), &[]).is_none());
        let own = Asks::one(&p, 0).waits();
        drop(first.got());
        drop(second.got());
        assert!(own.is_woken());
    });
}

/// But one that can use a server which is of no use to those in line does not wait for them.
#[test]
fn a_new_request_goes_past_those_who_wait_for_something_else() {
    rt::block_on(async {
        let p = pool(&[1, 1]);
        let picker = p.picker(0);
        let (a, _b) = (picker.pick(ip(), &[]).unwrap(), picker.pick(ip(), &[]).unwrap());
        let waits = Asks::any(&p, &[0]).waits();
        drop(a);
        assert_eq!(picker.pick(ip(), &[]).unwrap().index(), 0);
        let Some(Ok(Some(lease))) = Asks::any(&p, &[]).poll() else { panic!("it has to wait") };
        assert_eq!(lease.index(), 0);
        assert!(!waits.is_woken());
    });
}

/// Nobody waits for a server that has gone, whatever took it away.
#[test]
fn those_in_line_hear_when_there_is_no_server_left() {
    rt::block_on(async {
        let leave: [fn(&Server); 5] =
            [|s| s.set_up(false), |s| s.set_weight(0), |s| s.set_admin_state(AdminState::Drain), |s| s.set_agent_up(false), |s| s.move_to(vec![])];
        for leave in leave {
            let p = pool(&[1]);
            let _held = p.picker(0).pick(ip(), &[]).unwrap();
            let mut waits = Asks::any(&p, &[]).waits();
            leave(&p.servers()[0]);
            assert!(waits.is_woken());
            assert_eq!(waits.poll().unwrap().err(), Some(PickError::NoServer));
            assert_eq!(p.queued(), 0);
        }
    });
}

/// News that change nothing for those in line, as most replies of an agent, do not wake them.
#[test]
fn nobody_is_woken_for_nothing() {
    rt::block_on(async {
        let p = pool(&[1, 1]);
        let picker = p.picker(0);
        let _held = (picker.pick(ip(), &[]).unwrap(), picker.pick(ip(), &[]).unwrap());
        let all: Vec<Asks> = (0..10).map(|i| if i % 2 == 0 { Asks::any(&p, &[]) } else { Asks::one(&p, 0) }.waits()).collect();
        let s = &p.servers()[0];
        s.set_agent_up(true);
        s.set_up(true);
        s.set_weight(s.weight());
        s.set_max_connections(1);
        s.move_to(vec![addr(0)]);
        s.move_to(vec![addr(5), addr(0)]);
        p.servers()[1].set_up(false);
        assert!(all.iter().all(|a| !a.is_woken()));
        // Two more places: for the two who came first.
        s.set_max_connections(3);
        assert_eq!(all.iter().position(|a| !a.is_woken()), Some(2));
        assert_eq!(all.iter().filter(|a| a.is_woken()).count(), 2);
    });
}

/// `minconn`: the requests that wait are load too, else the limit would never rise for them.
#[test]
fn a_limit_that_follows_the_load_rises_with_those_who_wait() {
    rt::block_on(async {
        let spec = ServerSpec { max_connections: Some(10), minconn: Some(1), ..ServerSpec::new(addr(0)) };
        let p = Pool::with_options(vec![spec], Algo::RoundRobin, PoolOptions { fullconn: Some(20), ..PoolOptions::default() });
        let mut held = Vec::new();
        let mut waiting: Vec<Asks> = Vec::new();
        for n in 1..=20 {
            let mut new = Asks::any(&p, &[]);
            match new.poll() {
                Some(answer) => held.push(answer.unwrap().unwrap()),
                None => waiting.push(new),
            }
            let mut i = 0;
            while i < waiting.len() {
                match waiting[i].is_woken() {
                    true => held.push(waiting.remove(i).got()),
                    false => i += 1,
                }
            }
            // As HAProxy: the share of `fullconn` that is there, of the most.
            assert_eq!(held.len(), (n * 10 / 20).max(1), "of {n}");
        }
        // It falls with them, and then a place that gets free is no place.
        drop(waiting);
        held.truncate(5);
        assert!(p.picker(0).pick(ip(), &[]).is_none(), "5 of 5 x 10 / 20");
    });
}

// ---------------------------------------------------------------- the model

/// xorshift64.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

#[derive(Debug, Clone)]
enum Wants {
    Any { avoid: Vec<u64> },
    One { number: u64, forced: bool },
}

/// Who goes first: the class, the offset and the turn. (All of a test happens in one moment.)
type Order = (i16, i32, u32);

struct Waiter {
    order: Order,
    wants: Wants,
    asks: Asks,
    /// Set when it is found woken.
    then: Option<Then>,
}

/// What a request could get when it got its place.
struct Then {
    /// The servers that it may use.
    right: HashSet<u64>,
    /// The servers that somebody could use who came before it and has not been woken.
    wanted_before: HashSet<u64>,
}

struct World {
    pool: Arc<Pool>,
    pickers: Vec<Rc<Picker>>,
    allbackups: bool,
    /// Rules give priorities.
    ranks: bool,
    fullconn: u32,
    minconn: Vec<u32>,
    waiting: Vec<Waiter>,
    held: Vec<Lease>,
    next: u32,
    served: Rc<Cell<u32>>,
}

impl World {
    fn new(dice: &mut Dice) -> World {
        let n = 1 + dice.below(5);
        let ramps = dice.one_in(3);
        let mut minconn = Vec::new();
        let specs = (0..n).map(|i| {
            let max = dice.below(4) as u32;
            let min = if ramps && max > 1 { 1 + dice.below(max as usize - 1) as u32 } else { 0 };
            minconn.push(min);
            ServerSpec {
                max_connections: (max > 0).then_some(max),
                minconn: (min > 0).then_some(min),
                weight: 1 + dice.below(3) as u16,
                backup: i > 0 && dice.one_in(3),
                ..ServerSpec::new(addr(i))
            }
        });
        let specs = specs.collect();
        let algo = [Algo::RoundRobin, Algo::LeastConn, Algo::Random, Algo::RandomDraws(2), Algo::First, Algo::Source, Algo::Hash][dice.below(7)];
        let method = [HashMethod::Rendezvous, HashMethod::MapBased, HashMethod::Consistent][dice.below(3)];
        let hash = HashOptions { method, balance_factor: dice.one_in(3).then_some(125), key: Default::default(), affinity: Default::default() };
        let (allbackups, fullconn) = (dice.one_in(2), if ramps { 1 + dice.below(12) as u32 } else { 0 });
        let pool = Pool::with_options(specs, algo, PoolOptions { allbackups, fullconn: Some(fullconn), hash });
        let pickers = (0..2).map(|i| Rc::new(pool.picker(i))).collect();
        World { pool, pickers, allbackups, ranks: dice.one_in(2), fullconn, minconn, waiting: Vec::new(), held: Vec::new(), next: 0, served: Rc::default() }
    }

    fn servers(&self) -> Arc<[Arc<Server>]> {
        self.pool.servers()
    }

    /// Whether the state of the server at `i` lets a request have it that wants this.
    fn may(&self, wants: &Wants, i: usize) -> bool {
        let servers = self.servers();
        let s = &servers[i];
        match wants {
            Wants::One { number, forced } => s.number() == *number && (*forced || s.takes_its_own()),
            Wants::Any { avoid } => {
                let good = |s: &&Arc<Server>| s.usable() && !avoid.contains(&s.number());
                let first_backup = servers.iter().find(|s| s.backup && s.usable()).map(|s| s.number());
                good(&s)
                    && (!s.backup
                        || !servers.iter().filter(|s| !s.backup).any(|s| good(&s)) && (self.allbackups || first_backup == Some(s.number())))
            }
        }
    }

    fn has_room(&self, i: usize) -> bool {
        let servers = self.servers();
        let (s, max) = (&servers[i], servers[i].max_connections());
        let mut limit = max;
        if self.minconn[i] > 0 && self.fullconn > 0 && self.minconn[i] < max {
            let load: u32 = servers.iter().map(|s| s.active()).sum::<u32>() + self.waiting.iter().filter(|w| !w.asks.is_woken()).count() as u32;
            if load < self.fullconn {
                limit = (load * max / self.fullconn).max(self.minconn[i]);
            }
        }
        limit == 0 || s.active() < limit
    }

    /// The servers that a request may use, by their numbers.
    fn right_for(&self, wants: &Wants) -> HashSet<u64> {
        let servers = self.servers();
        (0..servers.len()).filter(|&i| self.may(wants, i)).map(|i| servers[i].number()).collect()
    }

    fn now(&self, order: Order, wants: &Wants) -> Then {
        let older = self.waiting.iter().filter(|w| w.order < order && !w.asks.is_woken());
        Then { right: self.right_for(wants), wanted_before: older.flat_map(|w| self.right_for(&w.wants)).collect() }
    }

    fn settle(&mut self, (.., id): Order, answer: Answer, then: &Then) {
        match answer {
            Ok(Some(lease)) => {
                let number = lease.server().number();
                assert!(then.right.contains(&number), "{id} has got {}, which is not for it", lease.index());
                assert!(!then.wanted_before.contains(&number), "{id} has overtaken somebody on {}", lease.index());
                self.served.set(self.served.get() + 1);
                self.held.push(lease);
            }
            Ok(None) | Err(PickError::NoServer) => assert!(then.right.is_empty(), "{id} is sent away for nothing"),
            Err(PickError::QueueTimeout) => panic!("{id} has waited in vain"),
            Err(PickError::QueueFull) => panic!("{id} waits for any server"),
        }
    }

    fn arrives(&mut self, dice: &mut Dice) {
        let servers = self.servers();
        let picker = self.pickers[dice.below(2)].clone();
        let (id, key) = (self.next, dice.0);
        self.next += 1;
        // Few different ones, so that there are many of the same.
        let priority = match self.ranks && dice.one_in(2) {
            true => Priority::new(dice.below(3) as i64 - 1, (dice.below(3) as i64 - 1) * 100),
            false => Priority::default(),
        };
        let (order, stay) = ((priority.class(), priority.offset_ms(), id), Stay { limit: LONG, priority });
        let (wants, mut asks) = if dice.one_in(3) {
            let (number, forced) = (servers[dice.below(servers.len())].number(), dice.one_in(4));
            let future = async move {
                let Some(seat) = picker.find(Meant::Number(number), &[], forced) else { return Ok(None) };
                picker.wait_for(&seat, forced, stay).await
            };
            (Wants::One { number, forced }, Asks::new(future))
        } else {
            let all = [2, 5][dice.below(2)];
            let avoid: Vec<u64> = servers.iter().filter(|_| dice.one_in(all)).map(|s| s.number()).collect();
            let but = avoid.clone();
            (Wants::Any { avoid }, Asks::new(async move { picker.pick_wait_keyed(ip(), Some(key), &but, stay).await.map(Some) }))
        };
        match asks.poll() {
            Some(answer) => {
                let now = self.now(order, &wants);
                self.settle(order, answer, &now);
            }
            None => self.waiting.push(Waiter { order, wants, asks, then: None }),
        }
    }

    /// Something happens to a server.
    fn changes(&mut self, dice: &mut Dice) {
        let servers = self.servers();
        let s = &servers[dice.below(servers.len())];
        match dice.below(9) {
            0 => s.set_up(false),
            1 | 2 => s.set_up(true),
            3 => s.set_admin_state([AdminState::Drain, AdminState::Maint][dice.below(2)]),
            4 | 5 => s.set_admin_state(AdminState::Ready),
            6 => s.set_weight(dice.below(3) as u16),
            7 => s.set_stopping(dice.one_in(2)),
            _ => s.set_max_connections(dice.below(4) as u32),
        }
    }

    /// One of those who were woken runs.
    fn runs(&mut self, dice: &mut Dice) {
        let woken: Vec<usize> = (0..self.waiting.len()).filter(|&i| self.waiting[i].asks.is_woken()).collect();
        if woken.is_empty() {
            return;
        }
        let at = woken[dice.below(woken.len())];
        if let Some(answer) = self.waiting[at].asks.poll() {
            let w = self.waiting.remove(at);
            self.settle(w.order, answer, &w.then.expect("looked at when it was woken"));
        }
    }

    /// Nobody who could be served is left waiting.
    fn check(&mut self, after: &str) {
        let servers = self.servers();
        for at in 0..self.waiting.len() {
            let w = &self.waiting[at];
            if w.asks.is_woken() {
                if w.then.is_none() {
                    self.waiting[at].then = Some(self.now(w.order, &w.wants));
                }
                continue;
            }
            assert!((0..servers.len()).any(|i| self.may(&w.wants, i)), "after {after}: {:?} waits, and there is no server for it: {:?}", w.order, w.wants);
            for i in 0..servers.len() {
                assert!(!(self.may(&w.wants, i) && self.has_room(i)), "after {after}: {:?} waits, and there is a place on {i}: {:?}", w.order, w.wants);
            }
        }
        let waiting = self.waiting.iter().filter(|w| !w.asks.is_woken()).count();
        assert_eq!(self.pool.queued(), waiting, "after {after}: the length of the line");
    }

    /// All is well again: everybody who still waits is served.
    fn ends(mut self, dice: &mut Dice) {
        for s in self.servers().iter() {
            s.set_up(true);
            s.set_stopping(false);
            s.set_weight(1);
            s.set_admin_state(AdminState::Ready);
            self.check("the end");
        }
        let mut turns = 0;
        while !self.waiting.is_empty() {
            assert!(turns < 100_000, "{} wait for ever", self.waiting.len());
            turns += 1;
            self.runs(dice);
            if !self.held.is_empty() {
                drop(self.held.swap_remove(dice.below(self.held.len())));
            }
            self.check("a place given back");
        }
        self.held.clear();
        assert_eq!(self.pool.queued(), 0);
        assert!(self.servers().iter().all(|s| s.active() == 0), "a place has been lost");
    }
}

/// Requests come, are served, wait and leave, and servers go and come back, in any order. After each
/// step nobody waits who could have a place, and nobody has got one before somebody who was there first,
/// or whom the rules want to be first.
#[test]
fn a_place_is_never_free_while_somebody_waits_who_could_have_it() {
    rt::block_on(async {
        let mut served = 0;
        for seed in 1..=400u64 {
            let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let mut world = World::new(&mut dice);
            let count = world.served.clone();
            // How full it is, and how much happens to the servers, differs from world to world.
            let (arrivals, changes) = (3 + dice.below(5), 1 + dice.below(12));
            for _ in 0..250 {
                let what = match dice.below(20) {
                    n if n < arrivals => {
                        world.arrives(&mut dice);
                        "an arrival"
                    }
                    n if n < 12 => {
                        world.runs(&mut dice);
                        "a turn of one who was woken"
                    }
                    n if n < 17 => {
                        if !world.held.is_empty() {
                            drop(world.held.swap_remove(dice.below(world.held.len())));
                        }
                        "a place given back"
                    }
                    17 | 18 => {
                        if !world.waiting.is_empty() {
                            drop(world.waiting.remove(dice.below(world.waiting.len())));
                        }
                        "one who has left"
                    }
                    _ if dice.one_in(changes) => {
                        world.changes(&mut dice);
                        "a change of a server"
                    }
                    _ => continue,
                };
                world.check(&format!("{what} (seed {seed})"));
            }
            world.ends(&mut dice);
            served += count.get();
        }
        assert!(served > 10_000, "the model has to do something: {served}");
    });
}

/// The same on several threads at once, where only the end can be looked at: everybody is served, the
/// limits hold, and no place is lost.
#[test]
fn nobody_waits_for_ever_on_any_thread() {
    let spec = |i: usize, max| ServerSpec { max_connections: Some(max), ..ServerSpec::new(addr(i)) };
    let p = Pool::with_limits(vec![spec(0, 2), spec(1, 1), spec(2, 1)], Algo::LeastConn);
    let over = Arc::new(AtomicBool::new(false));
    // Servers come and go meanwhile, but for the last one.
    let changer = std::thread::spawn({
        let (p, over) = (p.clone(), over.clone());
        move || {
            let mut dice = Dice(7);
            while !over.load(SeqCst) {
                let s = &p.servers()[dice.below(2)];
                s.set_admin_state([AdminState::Drain, AdminState::Maint, AdminState::Ready][dice.below(3)]);
                s.set_up(!dice.one_in(3));
                std::thread::sleep(Duration::from_micros(50));
            }
        }
    });
    let answers = Arc::new(AtomicU32::new(0));
    let (p2, answers2) = (p.clone(), answers.clone());
    Runtime::new(4)
        .run(move |cx| {
            let (p, answers) = (p2.clone(), answers2.clone());
            async move {
                let picker = Rc::new(p.picker(cx.index));
                let done = Rc::new(Cell::new(0));
                for n in 0..400u32 {
                    let (p, picker, done, answers) = (p.clone(), picker.clone(), done.clone(), answers.clone());
                    rt::spawn(async move {
                        let s = p.servers();
                        let limit = Duration::from_secs(30);
                        let lease = match n % 4 {
                            0 => match picker.find(Meant::Number(s[(n / 4 % 3) as usize].number()), &[], false) {
                                Some(seat) => picker.wait_for(&seat, false, limit).await,
                                None => Ok(None),
                            },
                            1 => picker.pick_wait(ip(), &[s[0].number()], limit).await.map(Some),
                            _ => picker.pick_wait(ip(), &[], limit).await.map(Some),
                        };
                        assert_ne!(lease.as_ref().err(), Some(&PickError::QueueTimeout), "{n} has waited in vain");
                        // Some leave as soon as they have it.
                        if n % 7 != 0 {
                            rt::sleep(Duration::from_micros(100)).await;
                        }
                        assert!(s.iter().zip([2, 1, 1]).all(|(s, max)| s.active() <= max));
                        drop(lease);
                        done.set(done.get() + 1);
                        answers.fetch_add(1, SeqCst);
                    });
                }
                let started = Instant::now();
                while done.get() < 400 {
                    assert!(started.elapsed() < Duration::from_secs(40), "{} of 400", done.get());
                    rt::sleep(Duration::from_millis(1)).await;
                }
            }
        })
        .unwrap();
    over.store(true, SeqCst);
    changer.join().unwrap();
    assert_eq!(answers.load(SeqCst), 1600);
    assert_eq!((p.queued(), p.servers().iter().map(|s| s.active()).sum::<u32>()), (0, 0));
}

fn warms(max: u32, slowstart: Duration) -> (Arc<Pool>, Arc<Server>) {
    let p = Pool::with_limits(vec![ServerSpec { max_connections: Some(max), slowstart: Some(slowstart), ..ServerSpec::new(addr(0)) }], Algo::LeastConn);
    let s = p.servers()[0].clone();
    (p, s)
}

/// A cold server is not filled at once: its limit grows with its weight, from one.
#[test]
fn the_limit_of_a_server_grows_with_its_slowstart() {
    let hold = |p: &Arc<Pool>| {
        let picker = p.picker(0);
        (0..50).map_while(|_| picker.pick(ip(), &[])).collect::<Vec<_>>().len()
    };
    let (p, s) = warms(10, Duration::from_secs(3600));
    assert_eq!(hold(&p), 10, "a server that starts up is not cold");
    s.set_up(false);
    s.set_up(true);
    assert_eq!(hold(&p), 1);
    s.set_max_connections(0);
    assert_eq!(hold(&p), 50, "no limit is no limit");

    let (p, s) = warms(10, Duration::from_millis(100));
    s.set_up(false);
    s.set_up(true);
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(hold(&p), 10, "it is over");
}

/// Nobody gives a place back meanwhile, and those who wait get theirs as the limit rises.
#[test]
fn those_in_line_get_the_places_that_a_slowstart_adds() {
    rt::block_on(async {
        let (p, s) = warms(8, Duration::from_millis(200));
        s.set_up(false);
        s.set_up(true);
        let held = Rc::new(std::cell::RefCell::new(Vec::new()));
        let picker = Rc::new(p.picker(0));
        for _ in 0..8 {
            let (picker, held) = (picker.clone(), held.clone());
            rt::spawn(async move {
                let lease = picker.pick_wait(ip(), &[], LONG).await.unwrap();
                held.borrow_mut().push((Instant::now(), lease));
            });
        }
        let started = Instant::now();
        while held.borrow().len() < 8 {
            assert!(started.elapsed() < Duration::from_secs(5), "{} of 8", held.borrow().len());
            rt::sleep(Duration::from_millis(1)).await;
        }
        let first = held.borrow()[0].0;
        assert!(held.borrow()[7].0 - first >= Duration::from_millis(100), "one after the other");
    });
}

/// Also those who were in line before the server came back.
#[test]
fn a_server_that_comes_back_slowly_takes_the_line_step_by_step() {
    rt::block_on(async {
        let primary = ServerSpec { max_connections: Some(6), slowstart: Some(Duration::from_millis(200)), ..ServerSpec::new(addr(0)) };
        let p = Pool::with_limits(vec![primary, ServerSpec { max_connections: Some(1), backup: true, ..ServerSpec::new(addr(1)) }], Algo::RoundRobin);
        p.servers()[0].set_up(false);
        let picker = Rc::new(p.picker(0));
        let served = Rc::new(Cell::new(0));
        for _ in 0..7 {
            let (picker, served) = (picker.clone(), served.clone());
            rt::spawn(async move {
                std::mem::forget(picker.pick_wait(ip(), &[], LONG).await.unwrap());
                served.set(served.get() + 1);
            });
        }
        rt::sleep(Duration::from_millis(5)).await;
        assert_eq!(served.get(), 1, "the backup is full");
        p.servers()[0].set_up(true);
        rt::sleep(Duration::from_millis(5)).await;
        assert!((2..=3).contains(&served.get()), "{}", served.get());
        let started = Instant::now();
        while served.get() < 7 {
            assert!(started.elapsed() < Duration::from_secs(5), "{} of 7", served.get());
            rt::sleep(Duration::from_millis(1)).await;
        }
    });
}
