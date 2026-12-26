//! Random ids. A thread takes random bytes from the system in pieces of a kilobyte, so that not
//! every request makes a call for its own.

use std::cell::RefCell;

struct Pool {
    bytes: [u8; 1024],
    used: usize,
}

thread_local! {
    static POOL: RefCell<Pool> = const { RefCell::new(Pool { bytes: [0; 1024], used: 1024 }) };
}

fn random<const N: usize>() -> [u8; N] {
    POOL.with_borrow_mut(|pool| {
        if pool.used + N > pool.bytes.len() {
            getrandom::fill(&mut pool.bytes).expect("the system gives random numbers");
            pool.used = 0;
        }
        let mut out = [0; N];
        out.copy_from_slice(&pool.bytes[pool.used..pool.used + N]);
        pool.used += N;
        out
    })
}

/// An id that is all zeros means none.
fn nonzero<const N: usize>() -> [u8; N] {
    loop {
        let id = random::<N>();
        if id != [0; N] {
            return id;
        }
    }
}

pub fn trace_id() -> [u8; 16] {
    nonzero()
}

pub fn span_id() -> [u8; 8] {
    nonzero()
}

/// The draw of one trace for [`crate::Ratio::takes`].
pub fn roll() -> u32 {
    u32::from_le_bytes(random())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    #[test]
    fn ids_do_not_repeat_across_refills() {
        let spans: HashSet<[u8; 8]> = (0..1000).map(|_| super::span_id()).collect();
        let traces: HashSet<[u8; 16]> = (0..1000).map(|_| super::trace_id()).collect();
        assert_eq!((spans.len(), traces.len()), (1000, 1000));
    }
}
