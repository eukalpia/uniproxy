use uniproxy_buf::{Buf, BufPool};

#[test]
fn get_returns_empty_buf_of_requested_capacity() {
    let p = BufPool::new(16384, 8);
    let b = p.get();
    assert_eq!(b.capacity(), 16384);
    assert!(b.is_empty());
}

#[test]
fn dropped_buf_returns_to_pool_and_is_reused_cleared() {
    let p = BufPool::new(64, 8);
    let mut b = p.get();
    b.spare_mut()[..3].copy_from_slice(b"abc");
    b.commit(3);
    drop(b);
    assert_eq!(p.cached(), 1);
    let b = p.get();
    assert!(b.is_empty());
    assert_eq!(b.capacity(), 64);
    assert_eq!(p.cached(), 0);
}

#[test]
fn pool_never_caches_more_than_max() {
    let p = BufPool::new(64, 2);
    let v: Vec<_> = (0..5).map(|_| p.get()).collect();
    drop(v);
    assert_eq!(p.cached(), 2);
}

#[test]
fn advance_and_commit_track_window() {
    let mut b = Buf::from_vec(b"hello".to_vec());
    b.advance(2);
    assert_eq!(b.as_slice(), b"llo");
    assert_eq!(b.len(), 3);
}

#[test]
#[should_panic]
fn commit_past_capacity_panics() {
    let p = BufPool::new(4, 1);
    let mut b = p.get();
    b.commit(5);
}

#[test]
#[should_panic]
fn advance_past_len_panics() {
    let mut b = Buf::from_vec(b"ab".to_vec());
    b.advance(3);
}

#[test]
fn spare_mut_is_the_free_tail() {
    let p = BufPool::new(8, 1);
    let mut b = p.get();
    assert_eq!(b.spare_mut().len(), 8);
    b.spare_mut()[..5].copy_from_slice(b"hello");
    b.commit(5);
    assert_eq!(b.spare_mut().len(), 3);
    assert_eq!(b.as_slice(), b"hello");
    b.advance(5);
    assert!(b.is_empty());
    b.clear();
    assert_eq!(b.spare_mut().len(), 8);
}

#[test]
fn from_vec_buf_is_not_pooled_and_full() {
    let b = Buf::from_vec(b"abc".to_vec());
    assert_eq!(b.len(), 3);
    assert_eq!(b.capacity(), 3);
    drop(b);
}

#[test]
fn cloned_pool_shares_cache() {
    let p = BufPool::new(32, 4);
    let q = p.clone();
    drop(q.get());
    assert_eq!(p.cached(), 1);
}

#[test]
fn buf_outliving_pool_is_freed() {
    let p = BufPool::new(32, 4);
    let b = p.get();
    drop(p);
    drop(b);
}

mod prop {
    use proptest::prelude::*;
    use uniproxy_buf::BufPool;

    proptest! {
        #[test]
        fn window_invariants(ops in proptest::collection::vec((0u8..3, 0usize..40), 0..64)) {
            let p = BufPool::new(32, 2);
            let mut b = p.get();
            let mut model: Vec<u8> = Vec::new();
            let mut written = 0usize; // len from the start of storage
            for (kind, n) in ops {
                match kind {
                    0 => {
                        let n = n.min(b.spare_mut().len());
                        for i in 0..n { b.spare_mut()[i] = (written + i) as u8; }
                        b.commit(n);
                        model.extend((0..n).map(|i| (written + i) as u8));
                        written += n;
                    }
                    1 => {
                        let n = n.min(b.len());
                        b.advance(n);
                        model.drain(..n);
                    }
                    _ => { b.clear(); model.clear(); written = 0; }
                }
                prop_assert_eq!(b.as_slice(), &model[..]);
                prop_assert_eq!(b.len(), model.len());
                prop_assert_eq!(b.is_empty(), model.is_empty());
                prop_assert_eq!(b.capacity(), 32);
                prop_assert_eq!(b.spare_mut().len(), 32 - written);
            }
        }
    }
}

#[test]
fn compact_moves_window_to_front_and_frees_spare() {
    let pool = BufPool::new(8, 1);
    let mut b = pool.get();
    b.spare_mut()[..6].copy_from_slice(b"abcdef");
    b.commit(6);
    b.advance(4);
    assert_eq!(b.spare_mut().len(), 2);
    b.compact();
    assert_eq!(b.as_slice(), b"ef");
    assert_eq!(b.spare_mut().len(), 6);
}

#[test]
fn a_pool_knows_how_many_buffers_are_out() {
    let p = BufPool::new(8, 1);
    let (a, b) = (p.get(), p.get());
    assert_eq!(p.handed_out(), 2);
    drop(a);
    assert_eq!(p.handed_out(), 1);
    drop(b);
    assert_eq!((p.handed_out(), p.cached()), (0, 1));
}

#[test]
fn bytes_go_in_front_where_there_is_room() {
    let mut b = Buf::from_vec(b"headbody".to_vec());
    assert!(!b.prepend(b"x"), "nothing is consumed yet");
    b.advance(4);
    assert!(!b.prepend(b"longer"));
    assert_eq!(b.as_slice(), b"body", "a refusal changes nothing");
    assert!(b.prepend(b"a "));
    assert_eq!(b.as_slice(), b"a body");
    assert!(b.prepend(b"in"));
    assert_eq!(b.as_slice(), b"ina body");
    assert!(b.prepend(b""));
    assert!(!b.prepend(b"x"));
}
