//! Owned I/O buffers and a per-thread buffer pool.
//!
//! A [`Buf`] is a fixed-capacity byte region with a data window:
//!
//! ```text
//! 0 ........ pos ======== len ________ cap
//!            [  data     ][  spare     ]
//! ```
//!
//! Readers fill `spare_mut()` and `commit(n)`; writers send `as_slice()` and `advance(n)`.
//! Buffers handed out by a [`BufPool`] go back to it on drop. Both types are `!Send`:
//! a pool belongs to one thread, like the connections that use it.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::cell::{Cell, RefCell};
use std::fmt;
use std::rc::Rc;

struct PoolInner {
    buf_size: usize,
    max_cached: usize,
    free: RefCell<Vec<Box<[u8]>>>,
    /// Buffers handed out and not given back yet.
    out: Cell<usize>,
}

/// A per-thread cache of equally sized buffers. Cloning is cheap and shares the cache.
#[derive(Clone)]
pub struct BufPool {
    inner: Rc<PoolInner>,
}

impl BufPool {
    /// Creates a pool of `buf_size`-byte buffers that keeps at most `max_cached` free ones.
    pub fn new(buf_size: usize, max_cached: usize) -> BufPool {
        BufPool {
            inner: Rc::new(PoolInner {
                buf_size,
                max_cached,
                free: RefCell::new(Vec::new()),
                out: Cell::new(0),
            }),
        }
    }

    /// Returns an empty buffer: a cached one if available, otherwise a new allocation.
    pub fn get(&self) -> Buf {
        let cached = self.inner.free.borrow_mut().pop();
        let data = cached.unwrap_or_else(|| vec![0u8; self.inner.buf_size].into_boxed_slice());
        self.inner.out.set(self.inner.out.get() + 1);
        Buf {
            data,
            pos: 0,
            len: 0,
            pool: Some(self.inner.clone()),
        }
    }

    /// Number of free buffers currently held by the pool.
    pub fn cached(&self) -> usize {
        self.inner.free.borrow().len()
    }

    /// Buffers handed out and not given back yet.
    pub fn handed_out(&self) -> usize {
        self.inner.out.get()
    }

    /// Capacity of every buffer this pool hands out.
    pub fn buf_size(&self) -> usize {
        self.inner.buf_size
    }
}

impl fmt::Debug for BufPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BufPool")
            .field("buf_size", &self.inner.buf_size)
            .field("max_cached", &self.inner.max_cached)
            .field("cached", &self.cached())
            .finish()
    }
}

/// An owned byte buffer with a `[pos..len]` data window and a `[len..cap]` spare tail.
pub struct Buf {
    data: Box<[u8]>,
    pos: usize,
    len: usize,
    pool: Option<Rc<PoolInner>>,
}

impl Buf {
    /// Wraps `v` as a full buffer (`len == capacity == v.len()`) that does not belong to a pool.
    pub fn from_vec(v: Vec<u8>) -> Buf {
        let data = v.into_boxed_slice();
        let len = data.len();
        Buf {
            data,
            pos: 0,
            len,
            pool: None,
        }
    }

    /// The data window `[pos..len]`.
    pub fn as_slice(&self) -> &[u8] {
        &self.data[self.pos..self.len]
    }

    /// The same, to be changed in place.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[self.pos..self.len]
    }

    /// The writable spare tail `[len..cap]`.
    pub fn spare_mut(&mut self) -> &mut [u8] {
        &mut self.data[self.len..]
    }

    /// Marks `n` bytes of the spare tail as data. Panics if `n` exceeds the spare space.
    pub fn commit(&mut self, n: usize) {
        assert!(
            n <= self.data.len() - self.len,
            "Buf::commit({n}) past capacity (len {}, cap {})",
            self.len,
            self.data.len()
        );
        self.len += n;
    }

    /// Copies as much of `from` behind the data as there is room for, and says how much.
    pub fn append(&mut self, from: &[u8]) -> usize {
        let spare = self.spare_mut();
        let n = spare.len().min(from.len());
        spare[..n].copy_from_slice(&from[..n]);
        self.commit(n);
        n
    }

    /// Consumes `n` bytes from the front of the data window. Panics if `n > self.len()`.
    pub fn advance(&mut self, n: usize) {
        assert!(n <= self.len(), "Buf::advance({n}) past data (len {})", self.len());
        self.pos += n;
    }

    /// Puts `bytes` in front of the data, where consumed data was. False if there is no room.
    pub fn prepend(&mut self, bytes: &[u8]) -> bool {
        let Some(pos) = self.pos.checked_sub(bytes.len()) else { return false };
        self.data[pos..self.pos].copy_from_slice(bytes);
        self.pos = pos;
        true
    }

    /// Empties the buffer and makes the whole capacity spare again.
    pub fn clear(&mut self) {
        self.pos = 0;
        self.len = 0;
    }

    /// Moves the data window to the front so the whole free space becomes spare.
    /// Used after a partial send before receiving more into the same buffer.
    pub fn compact(&mut self) {
        if self.pos == 0 {
            return;
        }
        self.data.copy_within(self.pos..self.len, 0);
        self.len -= self.pos;
        self.pos = 0;
    }

    /// Number of data bytes (`len - pos`).
    pub fn len(&self) -> usize {
        self.len - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.pos == self.len
    }

    pub fn capacity(&self) -> usize {
        self.data.len()
    }
}

impl Drop for Buf {
    fn drop(&mut self) {
        let Some(pool) = self.pool.take() else { return };
        pool.out.set(pool.out.get().saturating_sub(1));
        // A buffer of another size can only come from a bug; never let it into the cache.
        if self.data.len() != pool.buf_size {
            return;
        }
        let mut free = pool.free.borrow_mut();
        if free.len() < pool.max_cached {
            free.push(std::mem::take(&mut self.data));
        }
    }
}

impl fmt::Debug for Buf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Buf")
            .field("pos", &self.pos)
            .field("len", &self.len)
            .field("cap", &self.data.len())
            .field("pooled", &self.pool.is_some())
            .finish()
    }
}
