//! What a member learns from a full table that is larger than one round of the sender, and by which
//! numbers the two count the updates.

use std::sync::{Arc, Mutex};

use uniproxy_peers::session::{Event, Role, Session};
use uniproxy_peers::store::TableStore;
use uniproxy_peers::table::{DataSpec, DataType, KeyType, Scalar, TableDef};

type Shared = Arc<Mutex<TableStore>>;

fn table(shards: u32) -> Shared {
    let def = TableDef::new("t", KeyType::Ipv4, 4, 3_600_000, vec![DataSpec::new(DataType::Gpc0)]).unwrap();
    let mut store = TableStore::new(def);
    store.set_shards(shards);
    Arc::new(Mutex::new(store))
}

fn put(table: &Shared, key: [u8; 4], value: u32) {
    table.lock().unwrap().upsert(1_000, &key, vec![vec![Scalar::Uint(value)]]).unwrap();
}

/// Keys of `shard` in the order of the walk over the table, beginning at `from`.
fn keys(table: &Shared, shard: u32, from: u32, n: usize) -> Vec<[u8; 4]> {
    let table = table.lock().unwrap();
    (from..).map(u32::to_be_bytes).filter(|k| table.shard_of(k) == shard).take(n).collect()
}

/// Lets both sides talk as their hosts do, until neither has anything to say. Returns what the second
/// one was told.
fn talk(a: &mut Session, b: &mut Session) -> Vec<Event> {
    let mut told = Vec::new();
    loop {
        let mut moved = false;
        while let Some(f) = a.poll_output() {
            told.extend(b.feed(&f));
            moved = true;
        }
        while let Some(f) = b.poll_output() {
            a.feed(&f);
            moved = true;
        }
        if !(a.more_work() | b.more_work() | moved) {
            return told;
        }
    }
}

/// `a` has the table `full` and sends to `b`, a member of `shard`.
fn pair(full: &Shared, empty: &Shared, shard: u32) -> (Session, Session) {
    let mut a = Session::new(Role::Connect, "a", "b").unwrap().with_shard(shard);
    let mut b = Session::new(Role::Accept, "b", "a").unwrap();
    a.add_table(full.clone()).unwrap();
    b.add_table(empty.clone()).unwrap();
    a.on_tick(1_000);
    b.on_tick(1_000);
    (a, b)
}

/// Thousands of entries that are not for the member lie between those that are: the end of the answer
/// comes after the last of them.
#[test]
fn the_end_of_a_full_answer_comes_after_its_last_entry() {
    let (full, empty) = (table(2), table(2));
    let first = keys(&full, 1, 0, 3);
    let others = keys(&full, 2, 100, 3_000);
    let last = keys(&full, 1, 1 << 24, 3);
    for key in first.iter().chain(&others).chain(&last) {
        put(&full, *key, 7);
    }
    let (mut a, mut b) = pair(&full, &empty, 1);
    // Only the request makes `a` send what it has: nothing of it is new.
    while let Some(f) = a.poll_output() {
        b.feed(&f);
    }
    while let Some(f) = b.poll_output() {
        a.feed(&f);
    }
    assert!(b.request_resync());
    let told = talk(&mut a, &mut b);
    let end = told.iter().rposition(|e| matches!(e, Event::ResyncFinished { partial: false })).expect("the answer ends");
    let last_entry = told.iter().rposition(|e| matches!(e, Event::EntryUpdated { .. })).expect("it has entries");
    assert!(last_entry < end, "an entry came after the end");
    let got: Vec<Vec<u8>> = empty.lock().unwrap().snapshot().into_keys().collect();
    let mut wanted: Vec<Vec<u8>> = first.iter().chain(&last).map(|k| k.to_vec()).collect();
    wanted.sort();
    assert_eq!(got, wanted);
    assert!(!a.is_teaching(), "the end was confirmed");
}

/// Two members count the updates of a table alike when some of them are not sent.
#[test]
fn an_update_after_one_that_is_not_sent_says_its_number() {
    let (full, empty) = (table(2), table(2));
    let (ours, others) = (keys(&full, 1, 0, 3), keys(&full, 2, 0, 3));
    let (mut a, mut b) = pair(&full, &empty, 1);
    talk(&mut a, &mut b);
    for (mine, other) in ours.iter().zip(&others) {
        put(&full, *mine, 1);
        put(&full, *other, 1);
        let told = talk(&mut a, &mut b);
        let sent = full.lock().unwrap().localupdate() - 1;
        let numbers: Vec<u32> = told.iter().filter_map(|e| if let Event::EntryUpdated { update_id, .. } = e { Some(*update_id) } else { None }).collect();
        assert_eq!(numbers, [sent]);
        assert_eq!(a.table_cursors()[0].acked, sent);
    }
    // Those of a member that gets everything follow each other without a gap.
    let (all, copy) = (table(2), table(2));
    let (mut a, mut b) = pair(&all, &copy, 0);
    for n in 1..=20u32 {
        put(&all, n.to_be_bytes(), n);
    }
    talk(&mut a, &mut b);
    assert_eq!(a.table_cursors()[0].acked, 20);
    assert_eq!(copy.lock().unwrap().len(), 20);
}
