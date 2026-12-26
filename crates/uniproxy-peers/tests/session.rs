//! Two sessions wired back to back in memory (no sockets): A connects to B.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use uniproxy_peers::session::{CloseReason, Event, Role, Session};
use uniproxy_peers::store::TableStore;
use uniproxy_peers::table::{DataSpec, DataType, Freq, KeyType, Scalar, TableDef};
use uniproxy_peers::wire::{CLASS_STICKTABLE, STKT_UPDATE_TIMED, STKT_INCUPDATE_TIMED};

type Shared = Arc<Mutex<TableStore>>;

const EXPIRE_MS: u32 = 3_600_000;

fn shared(def: TableDef) -> Shared {
    Arc::new(Mutex::new(TableStore::new(def)))
}

/// Five tables covering every key type, scalars, arrays, and frequency counters.
fn defs() -> Vec<TableDef> {
    vec![
        TableDef::new(
            "conn",
            KeyType::Ipv4,
            4,
            EXPIRE_MS,
            vec![
                DataSpec::new(DataType::ConnCnt),
                DataSpec::new(DataType::ConnRate).with_period(10_000),
                DataSpec::new(DataType::BytesInCnt),
                DataSpec::new(DataType::BytesOutRate).with_period(10_000),
            ],
        )
        .unwrap(),
        TableDef::new(
            "hdr",
            KeyType::Str,
            32,
            EXPIRE_MS,
            vec![
                DataSpec::new(DataType::Gpc0),
                DataSpec::new(DataType::GpcRate)
                    .with_nbelem(4)
                    .with_period(1000),
                DataSpec::new(DataType::Gpt).with_nbelem(2),
            ],
        )
        .unwrap(),
        TableDef::new(
            "sid",
            KeyType::Sint,
            4,
            EXPIRE_MS,
            vec![
                DataSpec::new(DataType::ServerId),
                DataSpec::new(DataType::Gpt0),
                DataSpec::new(DataType::Gpc1),
            ],
        )
        .unwrap(),
        TableDef::new(
            "tok",
            KeyType::Bin,
            8,
            EXPIRE_MS,
            vec![
                DataSpec::new(DataType::GlitchCnt),
                DataSpec::new(DataType::HttpReqRate).with_period(5000),
                DataSpec::new(DataType::Gpc0),
            ],
        )
        .unwrap(),
        TableDef::new(
            "v6",
            KeyType::Ipv6,
            16,
            EXPIRE_MS,
            vec![DataSpec::new(DataType::HttpReqCnt)],
        )
        .unwrap(),
    ]
}

/// Deterministic xorshift, so failures reproduce.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn random_key(def: &TableDef, slot: u64) -> Vec<u8> {
    // A small pool per table (slot in 0..150) so keys are updated again and again.
    let mut k = Rng(slot.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    match def.key_type {
        KeyType::Str => format!("host-{slot:03}-{}", def.name).into_bytes(),
        _ => k.bytes(def.key_len),
    }
}

fn random_values(rng: &mut Rng, def: &TableDef, now: u64) -> Vec<Vec<Scalar>> {
    def.data
        .iter()
        .map(|spec| {
            (0..spec.nbelem)
                .map(|_| match spec.ty.std_type() {
                    uniproxy_peers::table::StdType::Sint => Scalar::Sint(rng.next() as i32),
                    uniproxy_peers::table::StdType::Uint => Scalar::Uint(rng.next() as u32),
                    uniproxy_peers::table::StdType::Ull => Scalar::Ull(rng.next()),
                    uniproxy_peers::table::StdType::Frqp => {
                        // Even tick in the past (never before 0): the wire carries age = now - tick.
                        let age = rng.next() % 40_000;
                        Scalar::Freq(Freq {
                            tick_ms: now.saturating_sub(age) & !1,
                            curr: rng.next() as u32,
                            prev: rng.next() as u32,
                        })
                    }
                    uniproxy_peers::table::StdType::Dict => unreachable!("not in test tables"),
                })
                .collect()
        })
        .collect()
}

/// Delivers everything each side has to say until both are quiet. Returns the events each
/// side produced while being fed.
fn pump(a: &mut Session, b: &mut Session) -> (Vec<Event>, Vec<Event>) {
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    loop {
        let mut moved = false;
        while let Some(f) = a.poll_output() {
            eb.extend(b.feed(&f));
            moved = true;
        }
        while let Some(f) = b.poll_output() {
            ea.extend(a.feed(&f));
            moved = true;
        }
        if !moved {
            return (ea, eb);
        }
    }
}

fn frames_of(s: &mut Session) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while let Some(f) = s.poll_output() {
        v.push(f);
    }
    v
}

/// A connected pair, both established at `now`.
fn connected(now: u64) -> (Session, Session) {
    let mut a = Session::new(Role::Connect, "a", "b").unwrap();
    let mut b = Session::new(Role::Accept, "b", "a")
        .unwrap()
        .with_known_peers(&["a"]);
    a.on_tick(now);
    b.on_tick(now);
    pump(&mut a, &mut b);
    assert!(a.is_established() && b.is_established());
    (a, b)
}

fn assert_same(a: &[Shared], b: &[Shared]) {
    for (x, y) in a.iter().zip(b) {
        let x = x.lock().unwrap().snapshot();
        let y = y.lock().unwrap().snapshot();
        assert_eq!(x.len(), y.len());
        assert_eq!(x, y);
    }
}

#[test]
fn loopback_syncs_one_thousand_updates_across_all_key_types() {
    let now = 50_000;
    let a_tables: Vec<Shared> = defs().into_iter().map(shared).collect();
    let b_tables: Vec<Shared> = defs().into_iter().map(shared).collect();
    let (mut a, mut b) = connected(now);
    for t in &a_tables {
        a.add_table(Arc::clone(t)).unwrap();
    }
    for t in &b_tables {
        b.add_table(Arc::clone(t)).unwrap();
    }
    // add_table after establishment: the tables go out on the next pump.
    pump(&mut a, &mut b);

    let mut rng = Rng(0x1234_5678_9abc_def1);
    for i in 0..1000u64 {
        let t = (i % a_tables.len() as u64) as usize;
        let mut store = a_tables[t].lock().unwrap();
        let def = store.def().clone();
        let slot = rng.next() % 150;
        let key = random_key(&def, slot);
        let values = random_values(&mut rng, &def, now);
        store.upsert(now, &key, values).unwrap();
    }
    let (ea, eb) = pump(&mut a, &mut b);
    assert!(
        !ea.iter().chain(&eb).any(|e| matches!(e, Event::Closed(_))),
        "{ea:?} {eb:?}"
    );
    assert_same(&a_tables, &b_tables);

    // Every update was applied on the receiver, and the sender saw every ack.
    let applied = eb
        .iter()
        .filter(|e| matches!(e, Event::EntryUpdated { .. }))
        .count();
    assert!(applied >= 1000 - 150 * 5, "applied {applied}");
    for (name, acked) in a.progress() {
        let local = a_tables
            .iter()
            .find(|t| t.lock().unwrap().def().name == name)
            .unwrap();
        assert_eq!(
            acked,
            local.lock().unwrap().localupdate(),
            "table {name} not fully acked"
        );
    }
}

#[test]
fn heartbeat_every_three_seconds_of_silence() {
    let (mut a, mut b) = connected(0);
    assert!(frames_of(&mut a).is_empty());
    a.on_tick(2_999);
    assert!(frames_of(&mut a).is_empty());
    a.on_tick(3_000);
    assert_eq!(frames_of(&mut a), vec![vec![0x00, 0x04]]);
    // Peer keeps us alive: B hears the heartbeat at 3000 and stays up past 5000.
    b.on_tick(3_000);
    let ev = b.feed(&[0x00, 0x04]);
    assert_eq!(ev, vec![Event::Heartbeat]);
    assert!(b.on_tick(7_999).is_empty());
    assert!(b.is_established());
}

#[test]
fn silent_peer_times_out_after_five_seconds() {
    let (_a, mut b) = connected(0);
    b.on_tick(4_999);
    assert!(b.is_established());
    assert_eq!(b.on_tick(5_000), vec![Event::Closed(CloseReason::Timeout)]);
    assert!(b.is_closed());
}

#[test]
fn downgraded_session_sends_untimed_updates() {
    let mut a = Session::new(Role::Connect, "a", "b")
        .unwrap()
        .with_downgrade();
    let mut b = Session::new(Role::Accept, "b", "a")
        .unwrap()
        .with_known_peers(&["a"]);
    let t = shared(
        TableDef::new(
            "t",
            KeyType::Str,
            8,
            60_000,
            vec![DataSpec::new(DataType::Gpc0)],
        )
        .unwrap(),
    );
    a.add_table(Arc::clone(&t)).unwrap();
    pump(&mut a, &mut b);
    t.lock()
        .unwrap()
        .upsert(0, b"k", vec![vec![Scalar::Uint(1)]])
        .unwrap();
    let frames = frames_of(&mut a);
    // Define then incremental-or-identified update with type 0x80 (no timed form).
    let update = frames
        .iter()
        .find(|f| f[1] & 0x80 != 0 && f[1] != 0x82)
        .unwrap();
    assert_eq!(update[1], 0x80);
}

#[test]
fn teach_on_connect_resyncs_a_new_process_then_resumes_normal_push() {
    // The old process (A) teaches the new one (B) on connect. B starts empty.
    let a_t = shared(defs().remove(0));
    let b_t = shared(defs().remove(0));
    let mut rng = Rng(42);
    {
        let mut s = a_t.lock().unwrap();
        let def = s.def().clone();
        for slot in 0..300u64 {
            let key = random_key(&def, slot);
            let values = random_values(&mut rng, &def, 1000);
            s.upsert(1000, &key, values).unwrap();
        }
    }
    let mut a = Session::new(Role::Connect, "a", "b")
        .unwrap()
        .with_teach_on_connect();
    let mut b = Session::new(Role::Accept, "b", "a")
        .unwrap()
        .with_known_peers(&["a"]);
    a.add_table(Arc::clone(&a_t)).unwrap();
    b.add_table(Arc::clone(&b_t)).unwrap();
    b.expect_resync();
    a.on_tick(1000);
    b.on_tick(1000);
    let (ea, eb) = pump(&mut a, &mut b);
    assert!(
        eb.contains(&Event::ResyncFinished { partial: false }),
        "{eb:?}"
    );
    assert!(
        ea.iter()
            .any(|e| matches!(e, Event::Acked { table: 1, .. })),
        "{ea:?}"
    );
    assert_same(std::slice::from_ref(&a_t), std::slice::from_ref(&b_t));

    // After CONFIRM the teacher is back to on-the-fly updates: a new entry goes out.
    let def = a_t.lock().unwrap().def().clone();
    let values = random_values(&mut rng, &def, 2000);
    a_t.lock().unwrap().upsert(2000, b"late", values).unwrap();
    pump(&mut a, &mut b);
    assert_same(&[a_t], &[b_t]);
}

#[test]
fn learner_request_pulls_the_full_table() {
    let a_t = shared(defs().remove(0));
    let b_t = shared(defs().remove(0));
    let mut rng = Rng(7);
    {
        let mut s = a_t.lock().unwrap();
        let def = s.def().clone();
        for slot in 0..120u64 {
            let key = random_key(&def, slot);
            s.upsert(500, &key, random_values(&mut rng, &def, 500))
                .unwrap();
        }
    }
    let (mut a, mut b) = connected(500);
    a.add_table(Arc::clone(&a_t)).unwrap();
    b.add_table(Arc::clone(&b_t)).unwrap();
    pump(&mut a, &mut b);
    // Fresh peer asks for everything. A has acked nothing from B, so this is a full push.
    assert!(b.request_resync());
    let (ea, eb) = pump(&mut a, &mut b);
    assert!(ea.contains(&Event::ResyncRequested));
    assert!(eb.contains(&Event::ResyncFinished { partial: false }));
    assert_same(&[a_t], &[b_t]);
}

#[test]
fn partial_resync_reports_partial() {
    let a_t = shared(defs().remove(0));
    let b_t = shared(defs().remove(0));
    let mut a = Session::new(Role::Connect, "a", "b")
        .unwrap()
        .with_up_to_date(false);
    let mut b = Session::new(Role::Accept, "b", "a")
        .unwrap()
        .with_known_peers(&["a"]);
    a.add_table(a_t).unwrap();
    b.add_table(b_t).unwrap();
    pump(&mut a, &mut b);
    assert!(b.request_resync());
    let (_, eb) = pump(&mut a, &mut b);
    assert!(eb.contains(&Event::ResyncFinished { partial: true }));
}

#[test]
fn reconnect_resends_only_unacknowledged_updates() {
    let now = 9_000;
    let a_t = shared(defs().remove(0));
    let b_t = shared(defs().remove(0));
    let mut rng = Rng(99);
    let (mut a, mut b) = connected(now);
    a.add_table(Arc::clone(&a_t)).unwrap();
    b.add_table(Arc::clone(&b_t)).unwrap();
    {
        let mut s = a_t.lock().unwrap();
        let def = s.def().clone();
        for slot in 0..400u64 {
            let key = random_key(&def, slot);
            s.upsert(now, &key, random_values(&mut rng, &def, now))
                .unwrap();
        }
    }
    pump(&mut a, &mut b);
    let progress = a.progress();
    assert_eq!(progress["conn"], a_t.lock().unwrap().localupdate());

    // The link drops. A adds 100 entries while it is down.
    {
        let mut s = a_t.lock().unwrap();
        let def = s.def().clone();
        for slot in 400..500u64 {
            let key = random_key(&def, slot);
            s.upsert(now, &key, random_values(&mut rng, &def, now))
                .unwrap();
        }
    }

    // New sessions with the carried progress: only the 100 new updates go out.
    let mut a2 = Session::new(Role::Connect, "a", "b")
        .unwrap()
        .with_progress(progress.clone());
    let mut b2 = Session::new(Role::Accept, "b", "a")
        .unwrap()
        .with_known_peers(&["a"]);
    a2.add_table(Arc::clone(&a_t)).unwrap();
    b2.add_table(Arc::clone(&b_t)).unwrap();
    a2.on_tick(now);
    b2.on_tick(now);
    let mut updates = 0;
    loop {
        let mut moved = false;
        while let Some(f) = a2.poll_output() {
            if matches!(f[1], 0x80 | 0x81 | 0x85 | 0x86) {
                updates += 1;
            }
            b2.feed(&f);
            moved = true;
        }
        while let Some(f) = b2.poll_output() {
            a2.feed(&f);
            moved = true;
        }
        if !moved {
            break;
        }
    }
    assert_eq!(updates, 100, "only the unacknowledged updates are resent");
    assert_same(&[a_t], &[b_t]);
}

#[test]
fn progress_is_a_map_from_table_name_to_acked_update() {
    let (mut a, mut b) = connected(0);
    let t = shared(
        TableDef::new(
            "only",
            KeyType::Str,
            4,
            60_000,
            vec![DataSpec::new(DataType::Gpc0)],
        )
        .unwrap(),
    );
    a.add_table(Arc::clone(&t)).unwrap();
    b.add_table(shared(
        TableDef::new(
            "only",
            KeyType::Str,
            4,
            60_000,
            vec![DataSpec::new(DataType::Gpc0)],
        )
        .unwrap(),
    ))
    .unwrap();
    t.lock()
        .unwrap()
        .upsert(0, b"x", vec![vec![Scalar::Uint(1)]])
        .unwrap();
    pump(&mut a, &mut b);
    let expected: BTreeMap<String, u32> = [("only".to_owned(), 1)].into_iter().collect();
    assert_eq!(a.progress(), expected);
}

#[test]
fn first_log_update_after_a_full_resync_carries_its_id() {
    // A resync sends each entry with its own id, so the peer's counter is not ours any more.
    // The next log update must say its id, or the peer would count it from its last entry.
    let a_t = shared(defs().remove(0));
    let b_t = shared(defs().remove(0));
    let mut rng = Rng(11);
    let def = a_t.lock().unwrap().def().clone();
    for slot in 0..5u64 {
        let values = random_values(&mut rng, &def, 500);
        a_t.lock().unwrap().upsert(500, &random_key(&def, slot), values).unwrap();
    }
    let (mut a, mut b) = connected(500);
    a.add_table(Arc::clone(&a_t)).unwrap();
    b.add_table(Arc::clone(&b_t)).unwrap();
    pump(&mut a, &mut b);
    assert!(b.request_resync());
    pump(&mut a, &mut b);

    let values = random_values(&mut rng, &def, 600);
    a_t.lock().unwrap().upsert(600, &random_key(&def, 99), values).unwrap();
    a.on_tick(600);
    let kinds: Vec<u8> = frames_of(&mut a)
        .into_iter()
        .filter(|f| f[0] == CLASS_STICKTABLE && matches!(f[1], STKT_UPDATE_TIMED | STKT_INCUPDATE_TIMED))
        .map(|f| f[1])
        .collect();
    assert_eq!(kinds, [STKT_UPDATE_TIMED], "the id is explicit");
}

#[test]
fn full_peer_table_evicts_oldest_and_delivers_new_keys() {
    let def = TableDef::new(
        "bans",
        KeyType::Ipv4,
        4,
        60_000,
        vec![DataSpec::new(DataType::Gpc0)],
    )
    .unwrap();
    let a_store = Arc::new(Mutex::new(TableStore::with_capacity(def.clone(), 100)));
    let b_store = Arc::new(Mutex::new(TableStore::with_capacity(def, 100)));
    let (mut a, mut b) = connected(1_000);
    a.add_table(Arc::clone(&a_store)).unwrap();
    b.add_table(Arc::clone(&b_store)).unwrap();
    pump(&mut a, &mut b);

    // Fill both stores with 100 keys.
    for i in 0..100u32 {
        a_store
            .lock()
            .unwrap()
            .upsert(1_000 + u64::from(i), &i.to_be_bytes(), vec![vec![Scalar::Uint(1)]])
            .unwrap();
    }
    a.on_tick(1_200);
    b.on_tick(1_200);
    pump(&mut a, &mut b);
    assert_eq!(b_store.lock().unwrap().len(), 100);

    // The 101st key must evict the oldest key and reach the peer.
    let key100 = 100u32.to_be_bytes();
    a_store
        .lock()
        .unwrap()
        .upsert(1_500, &key100, vec![vec![Scalar::Uint(42)]])
        .unwrap();
    a.on_tick(1_500);
    b.on_tick(1_500);
    let (_, eb) = pump(&mut a, &mut b);
    assert!(
        eb.iter().any(|e| matches!(e, Event::EntryUpdated { key, .. } if key == &key100)),
        "peer must report the new key even when full: {eb:?}"
    );
    assert_eq!(b_store.lock().unwrap().len(), 100);
    assert_eq!(
        b_store.lock().unwrap().get(&key100),
        Some(vec![vec![Scalar::Uint(42)]])
    );
    assert!(b_store.lock().unwrap().get(&0u32.to_be_bytes()).is_none());

    // Honest heavy churn: 400 more keys in batches stay synced and bounded at 100.
    for i in 101..501u32 {
        let now = 2_000 + u64::from(i);
        a_store
            .lock()
            .unwrap()
            .upsert(now, &i.to_be_bytes(), vec![vec![Scalar::Uint(i)]])
            .unwrap();
        if i % 25 == 0 {
            a.on_tick(now);
            b.on_tick(now);
            pump(&mut a, &mut b);
        }
    }
    a.on_tick(3_000);
    b.on_tick(3_000);
    pump(&mut a, &mut b);
    assert_eq!(a_store.lock().unwrap().len(), 100);
    assert_eq!(a_store.lock().unwrap().snapshot(), b_store.lock().unwrap().snapshot());
}
