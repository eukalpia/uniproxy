//! The sender of a member with a shard: entries of other shards are passed over in bounded calls,
//! and the host gets the thread back between them.

use std::sync::{Arc, Mutex};

use uniproxy_peers::session::{Role, Session};
use uniproxy_peers::store::TableStore;
use uniproxy_peers::table::{DataSpec, DataType, KeyType, Scalar, TableDef};

const N: u32 = 100_000;

fn table() -> Arc<Mutex<TableStore>> {
    let def = TableDef::new("t", KeyType::Ipv4, 4, 3_600_000, vec![DataSpec::new(DataType::Gpc0)]).unwrap();
    let mut store = TableStore::new(def);
    store.set_shards(2);
    Arc::new(Mutex::new(store))
}

fn pump(a: &mut Session, b: &mut Session) {
    loop {
        let mut moved = false;
        while let Some(f) = a.poll_output() {
            b.feed(&f);
            moved = true;
        }
        while let Some(f) = b.poll_output() {
            a.feed(&f);
            moved = true;
        }
        if !moved {
            return;
        }
    }
}

/// 100 000 entries of shard 2 and one of shard 1, the last one written: a member of shard 1 must
/// get that one, and the sender must not hold the thread for the 100 000 others in one call.
#[test]
fn a_member_of_shard_one_passes_over_the_other_shard_in_bounded_calls() {
    let store = table();
    let key_of = |i: u32| i.to_be_bytes();
    let (mut two, mut one) = (Vec::new(), None);
    for i in 0..N * 4 {
        let key = key_of(i);
        let shard = store.lock().unwrap().shard_of(&key);
        if shard == 2 && two.len() < N as usize {
            two.push(key);
        } else if shard == 1 {
            one = Some(key);
        }
        if two.len() == N as usize && one.is_some() {
            break;
        }
    }
    let one = one.expect("a key of shard 1");
    {
        let mut s = store.lock().unwrap();
        for k in &two {
            s.upsert(1_000, k, vec![vec![Scalar::Uint(1)]]).unwrap();
        }
        s.upsert(1_000, &one, vec![vec![Scalar::Uint(1)]]).unwrap();
    }
    assert_eq!(two.len(), N as usize);

    let mut a = Session::new(Role::Connect, "a", "b").unwrap().with_shard(1);
    a.add_table(Arc::clone(&store)).unwrap();
    let mut b = Session::new(Role::Accept, "b", "a").unwrap().with_known_peers(&["a"]);
    a.on_tick(1_000);
    b.on_tick(1_000);
    pump(&mut a, &mut b);
    assert!(a.is_established() && b.is_established());

    // Calls that give nothing are the passes over the other shard; each is bounded.
    let (mut calls, mut empty_turns, mut frames_sent) = (0usize, 0usize, Vec::new());
    loop {
        calls += 1;
        assert!(calls < 10 * N as usize, "the sender never got to the entry of its shard");
        match a.poll_output() {
            Some(f) => frames_sent.push(f),
            None => {
                if !a.more_work() {
                    break;
                }
                empty_turns += 1;
            }
        }
    }
    assert!(empty_turns > 100, "the sender gave the thread back {empty_turns} times for 100 000 passes");
    // Every frame is either the table's definition or an update of the one entry of shard 1.
    let updates: Vec<&Vec<u8>> = frames_sent.iter().filter(|f| f.windows(4).any(|w| w == one)).collect();
    assert_eq!(updates.len(), 1, "exactly the entry of shard 1 is sent");
}
