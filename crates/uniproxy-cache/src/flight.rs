//! One fetch for many: whoever wants what is on its way from the server already waits for that, on whichever
//! thread, instead of asking the server as well.
//!
//! A fetch has a [`Lead`], which whoever does it holds, and a [`Seat`] for everybody who waits. The body
//! comes to all of them as it comes from the server, and each reads it at a pace of its own: the fetch does not
//! wait for a client, as long as there is a place for the answer. What is in the memory of the cache is in memory
//! here as well, and of what goes to the disk only the part that is not written yet; the rest is read from the
//! file. When there is no place any more (the answer turns out to be too large, the disk is full), a window
//! stays, and who cannot keep up with it is cut off.
//!
//! No wake-up gets lost: a stage is told, and a waker put down, under one lock; and a lead that is dropped, for
//! whatever reason, tells that it has gone.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

use uniproxy_io::file::File;

use crate::cache::PendingKey;
use crate::shown::Shown;

const SHARDS: usize = 16;
/// Keys that are told apart by [`Marks`]. Two that share a place cost each other the mark, no more.
const MARKS: usize = 1 << 14;
/// So many seconds nobody waits for an answer that was not for others the last time, unless one is stored sooner.
const UNSHARED: u64 = 60;
/// For so many seconds the server is not asked again for what it has just failed to give, if there is an old
/// answer.
const REST: u64 = 5;
/// What is read ahead of the slowest reader of an answer that is not kept.
const WINDOW: u64 = 256 * 1024;
/// So much may wait for the disk before the fetch does.
const UNWRITTEN: u64 = 4 * 1024 * 1024;
/// Pieces that are shorter are put together.
const PIECE: usize = 16 * 1024;
/// Fetches that go on without anybody who waits for them.
const MOST_ALONE: usize = 256;

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Remembers something of a key for a few seconds, in little memory: in the upper half of a place which key it is,
/// in the lower one until when.
struct Marks(Box<[AtomicU64]>);

impl Marks {
    fn new() -> Marks {
        Marks((0..MARKS).map(|_| AtomicU64::new(0)).collect())
    }

    fn place(&self, hash: u64) -> &AtomicU64 {
        &self.0[hash as usize % MARKS]
    }

    fn set(&self, hash: u64, until: u64) {
        self.place(hash).store((hash >> 32) << 32 | (until & 0xffff_ffff), Relaxed);
    }

    fn has(&self, hash: u64, now: u64) -> bool {
        let found = self.place(hash).load(Relaxed);
        found >> 32 == hash >> 32 && found & 0xffff_ffff > now & 0xffff_ffff
    }

    fn clear(&self, hash: u64, now: u64) {
        if self.has(hash, now) {
            self.place(hash).store(0, Relaxed);
        }
    }
}

/// The fetches of one site, over all threads.
pub struct Flights {
    /// Random keys of the process, so that nobody can choose what shares a place.
    hasher: RandomState,
    shards: [Mutex<HashMap<PendingKey, Arc<Flight>>>; SHARDS],
    unshared: Marks,
    failed: Marks,
    alone: AtomicUsize,
}

impl std::fmt::Debug for Flights {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Flights").field("under way", &self.under_way()).finish_non_exhaustive()
    }
}

impl Default for Flights {
    fn default() -> Flights {
        Flights { hasher: RandomState::new(), shards: Default::default(), unshared: Marks::new(), failed: Marks::new(), alone: AtomicUsize::new(0) }
    }
}

/// What a request does that finds nothing (or nothing fresh) in the cache.
pub(crate) enum Turn {
    /// It is the first one: it has the answer fetched, for which it waits like the others.
    Lead(Lead, Seat),
    /// It waits.
    Wait(Seat),
}

impl Flights {
    fn shard(&self, key: &PendingKey) -> MutexGuard<'_, HashMap<PendingKey, Arc<Flight>>> {
        lock(&self.shards[self.hash(key) as usize % SHARDS])
    }

    fn hash(&self, key: &PendingKey) -> u64 {
        self.hasher.hash_one(key)
    }

    /// Answers that are being fetched.
    pub fn under_way(&self) -> usize {
        self.shards.iter().map(|shard| lock(shard).len()).sum()
    }

    /// `asked`: this moment, for `Forgotten`; `is_past` tells of such a moment whether the resource has changed
    /// since.
    pub(crate) fn turn(self: &Arc<Self>, key: PendingKey, asked: u64, is_past: impl Fn(u64) -> bool) -> Turn {
        let mut shard = self.shard(&key);
        if let Some(flight) = shard.get(&key)
            && !is_past(flight.asked)
            && let Some(seat) = flight.sit()
        {
            return Turn::Wait(seat);
        }
        let flight = Arc::new(Flight { key: key.clone(), asked, state: Mutex::default() });
        shard.insert(key, flight.clone());
        drop(shard);
        let seat = flight.sit().expect("nothing has come of it yet");
        Turn::Lead(Lead { flights: self.clone(), flight }, seat)
    }

    /// Whether the answer to this was not for others a moment ago.
    pub(crate) fn is_unshared(&self, key: &PendingKey, now: u64) -> bool {
        self.unshared.has(self.hash(key), now)
    }

    /// For a while nobody waits for this.
    pub(crate) fn keep_apart(&self, key: &PendingKey, now: u64) {
        self.unshared.set(self.hash(key), now + UNSHARED);
    }

    /// An answer to this is being stored.
    pub(crate) fn is_for_all(&self, key: &PendingKey, now: u64) {
        let hash = self.hash(key);
        self.unshared.clear(hash, now);
        self.failed.clear(hash, now);
    }

    /// Whether the server has just failed to answer this.
    pub(crate) fn has_failed(&self, key: &PendingKey, now: u64) -> bool {
        self.failed.has(self.hash(key), now)
    }

    /// Another one may have taken the place meanwhile.
    fn remove(&self, flight: &Arc<Flight>) {
        let mut shard = self.shard(&flight.key);
        if shard.get(&flight.key).is_some_and(|now| Arc::ptr_eq(now, flight)) {
            shard.remove(&flight.key);
        }
    }
}

/// An answer that may be stored, up to its body.
#[derive(Debug)]
pub struct Coming {
    pub(crate) shown: Arc<Shown>,
    pub(crate) vary: u8,
    pub(crate) variant: Box<[u8]>,
    /// The length of its body, if the server has told it.
    pub(crate) len: Option<u64>,
}

impl Coming {
    /// How long its body is, if that is known.
    pub fn length(&self) -> Option<u64> {
        self.len
    }
}

/// The server has said that an old answer is still good.
#[derive(Debug)]
pub struct Renewed {
    pub(crate) shown: Arc<Shown>,
    pub(crate) vary: u8,
    pub(crate) variant: Box<[u8]>,
    pub(crate) len: u64,
}

/// What has come of a fetch.
#[derive(Debug, Clone)]
pub enum Heard {
    Comes(Arc<Coming>),
    Renewed(Arc<Renewed>),
    /// There is no answer: the status that says so.
    Failed(u16),
    /// The answer is for the one alone who has asked for it.
    Unshared,
    /// Whoever fetched it has given up.
    Gone,
}

/// How the chunks are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Keeps {
    /// All of them: they are in the memory of the cache soon.
    #[default]
    All,
    /// Until they are in the file.
    Unwritten,
    /// Until everybody has read them.
    Window,
}

/// A body on its way.
#[derive(Debug, Default)]
struct Tape {
    /// With where each of them begins.
    chunks: VecDeque<(u64, Arc<Vec<u8>>)>,
    len: u64,
    /// Nothing more comes. `false`: it was cut.
    over: Option<bool>,
    keeps: Keeps,
    /// So much of it is in this file, from there on.
    file: Option<(Arc<File>, u64)>,
    on_disk: u64,
}

impl Tape {
    fn in_file(&self) -> u64 {
        if self.file.is_some() { self.on_disk } else { 0 }
    }

    fn push(&mut self, bytes: &[u8]) {
        if let Some((_, last)) = self.chunks.back_mut()
            && last.len() + bytes.len() <= PIECE
            && let Some(last) = Arc::get_mut(last)
        {
            last.extend_from_slice(bytes);
        } else {
            self.chunks.push_back((self.len, Arc::new(bytes.to_vec())));
        }
        self.len += bytes.len() as u64;
    }

    /// Lets go what nobody needs. `lowest`: where the slowest reader is.
    fn trim(&mut self, lowest: u64) {
        let gone = match self.keeps {
            Keeps::All => return,
            Keeps::Unwritten => self.in_file(),
            Keeps::Window => self.in_file().max(lowest),
        };
        while self.chunks.front().is_some_and(|(at, chunk)| at + chunk.len() as u64 <= gone) {
            self.chunks.pop_front();
        }
    }

    fn held(&self) -> u64 {
        self.chunks.front().map_or(0, |(at, _)| self.len - at)
    }

    fn chunk(&self, at: u64) -> Option<(u64, Arc<Vec<u8>>)> {
        let after = self.chunks.partition_point(|(begins, _)| *begins <= at);
        let (begins, chunk) = self.chunks.get(after.checked_sub(1)?)?;
        (at < begins + chunk.len() as u64).then(|| (*begins, chunk.clone()))
    }

    /// Whether one that comes now can read all of it.
    fn is_whole(&self) -> bool {
        let begins = self.chunks.front().map_or(self.len, |(at, _)| *at);
        self.keeps != Keeps::Window && self.over != Some(false) && begins <= self.in_file()
    }
}

/// Somebody who waits.
#[derive(Debug, Default)]
struct Place {
    at: u64,
    waker: Option<Waker>,
}

#[derive(Debug, Default)]
struct State {
    stage: Option<Heard>,
    tape: Tape,
    places: Vec<Option<Place>>,
    free: Vec<usize>,
    /// Whoever fetches it waits: for the readers, or to be told that nobody waits any more.
    fetch: Option<Waker>,
}

impl State {
    fn seats(&self) -> usize {
        self.places.len() - self.free.len()
    }

    /// Of those who read what is not in the file.
    fn lowest(&self) -> u64 {
        self.places.iter().flatten().map(|place| place.at).min().unwrap_or(self.tape.len)
    }

    fn trim(&mut self) {
        if self.tape.keeps != Keeps::All {
            let lowest = if self.tape.keeps == Keeps::Window { self.lowest() } else { 0 };
            self.tape.trim(lowest);
        }
    }

    /// Everybody who waits, to be woken when the lock is free again.
    fn take_wakers(&mut self) -> Vec<Waker> {
        self.places.iter_mut().flatten().filter_map(|place| place.waker.take()).collect()
    }
}

pub(crate) struct Flight {
    key: PendingKey,
    /// When the server was asked.
    asked: u64,
    state: Mutex<State>,
}

impl std::fmt::Debug for Flight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Flight").finish_non_exhaustive()
    }
}

impl Flight {
    fn change(&self, change: impl FnOnce(&mut State)) {
        let wakers = {
            let mut state = lock(&self.state);
            change(&mut state);
            state.take_wakers()
        };
        wakers.into_iter().for_each(Waker::wake);
    }

    /// `None`: it is over, or its beginning has gone.
    fn sit(self: &Arc<Self>) -> Option<Seat> {
        let mut state = lock(&self.state);
        let is_open = match &state.stage {
            None | Some(Heard::Renewed(_)) => true,
            Some(Heard::Comes(_)) => state.tape.is_whole(),
            Some(Heard::Failed(_) | Heard::Unshared | Heard::Gone) => false,
        };
        if !is_open {
            return None;
        }
        let place = Some(Place::default());
        let n = match state.free.pop() {
            Some(n) => {
                state.places[n] = place;
                n
            }
            None => {
                state.places.push(place);
                state.places.len() - 1
            }
        };
        Some(Seat { flight: self.clone(), n, at: 0, hand: None })
    }

    /// So many bytes of the body are in the file, which `open` opens for reading if somebody will need it.
    pub fn written(&self, on_disk: u64, open: impl FnOnce() -> Option<(Arc<File>, u64)>) {
        let wants_file = {
            let mut state = lock(&self.state);
            state.tape.on_disk = on_disk;
            state.tape.keeps != Keeps::All && state.tape.file.is_none()
        };
        let file = if wants_file { open() } else { None };
        let waker = {
            let mut state = lock(&self.state);
            if wants_file {
                state.tape.file = file;
            }
            state.trim();
            state.fetch.take()
        };
        waker.into_iter().for_each(Waker::wake);
    }

    /// The disk does not take any more of it.
    pub fn is_lost(&self) {
        let waker = {
            let mut state = lock(&self.state);
            if state.tape.keeps == Keeps::Unwritten {
                state.tape.keeps = Keeps::Window;
            }
            state.fetch.take()
        };
        waker.into_iter().for_each(Waker::wake);
    }
}

/// The right to fetch an answer for all who wait for it. Dropped, it tells them that nothing comes, or nothing more.
#[derive(Debug)]
pub struct Lead {
    flights: Arc<Flights>,
    flight: Arc<Flight>,
}

impl Lead {
    pub(crate) fn flight(&self) -> &Arc<Flight> {
        &self.flight
    }

    pub(crate) fn tell(&self, heard: Heard) {
        self.flight.change(|state| state.stage = Some(heard));
    }

    /// The server has no answer, or one that says so: with this status. For a moment it is not asked again by those
    /// who have an old answer.
    pub fn failed(self, status: u16, now: u64) {
        self.flights.failed.set(self.flights.hash(&self.flight.key), now + REST);
        self.tell(Heard::Failed(status));
    }

    /// The answer is not for the others. `lasts`: that will be so with the next one as well, so that for a
    /// while nobody waits for it.
    pub fn unshared(self, lasts: bool, now: u64) {
        if lasts {
            self.flights.unshared.set(self.flights.hash(&self.flight.key), now + UNSHARED);
        }
        self.tell(Heard::Unshared);
    }

    /// The answer may be stored: these are its first fields.
    pub(crate) fn comes(&self, coming: Coming, keeps: Keeps, now: u64) {
        self.flights.is_for_all(&self.flight.key, now);
        self.flight.change(|state| {
            state.tape.keeps = keeps;
            state.stage = Some(Heard::Comes(Arc::new(coming)));
        });
    }

    pub(crate) fn renewed(&self, renewed: Renewed, now: u64) {
        self.flights.failed.clear(self.flights.hash(&self.flight.key), now);
        self.tell(Heard::Renewed(Arc::new(renewed)));
    }

    /// The next bytes of the body.
    pub(crate) fn push(&self, bytes: &[u8], keeps: Keeps) {
        self.flight.change(|state| {
            // (The disk may have told already that it takes no more.)
            if keeps == Keeps::Window || state.tape.keeps == Keeps::All {
                state.tape.keeps = keeps;
            }
            state.tape.push(bytes);
            state.trim();
        });
    }

    /// All of the body has come.
    pub(crate) fn is_over(&self) {
        self.flight.change(|state| state.tape.over = Some(true));
    }

    /// The whole body, if all of it is in memory.
    pub(crate) fn body(&self) -> Option<Vec<u8>> {
        self.flight.body()
    }

    pub fn watch(&self) -> Watch {
        Watch { flights: self.flights.clone(), flight: self.flight.clone() }
    }
}

impl Flight {
    fn body(&self) -> Option<Vec<u8>> {
        let state = lock(&self.state);
        let tape = &state.tape;
        let is_here = tape.keeps == Keeps::All && tape.held() == tape.len;
        is_here.then(|| tape.chunks.iter().flat_map(|(_, chunk)| chunk.iter().copied()).collect())
    }
}

impl Drop for Lead {
    fn drop(&mut self) {
        self.flights.remove(&self.flight);
        self.flight.change(|state| match state.stage {
            None => state.stage = Some(Heard::Gone),
            Some(Heard::Comes(_)) => state.tape.over = state.tape.over.or(Some(false)),
            _ => {}
        });
    }
}

/// How a fetch looks after those who wait for it.
pub struct Watch {
    flights: Arc<Flights>,
    flight: Arc<Flight>,
}

/// One of the fetches that go on for nobody.
pub struct Alone(Arc<Flights>);

impl Drop for Alone {
    fn drop(&mut self) {
        self.0.alone.fetch_sub(1, Relaxed);
    }
}

impl Watch {
    /// Waits until nobody waits for the answer.
    pub fn poll_alone(&self, waker: &Waker) -> Poll<()> {
        let mut state = lock(&self.flight.state);
        if state.seats() == 0 {
            return Poll::Ready(());
        }
        state.fetch = Some(waker.clone());
        Poll::Pending
    }

    pub fn is_alone(&self) -> bool {
        self.readers() == 0
    }

    /// How many wait for the answer, or read it.
    pub fn readers(&self) -> usize {
        lock(&self.flight.state).seats()
    }

    /// Goes on all the same. `None`: enough of them do already.
    pub fn go_on(&self) -> Option<Alone> {
        let before = self.flights.alone.fetch_add(1, Relaxed);
        let alone = Alone(self.flights.clone());
        (before < MOST_ALONE).then_some(alone)
    }

    /// Whether it is the disk that sets the pace, and not those who read it.
    pub fn is_for_disk(&self) -> bool {
        lock(&self.flight.state).tape.keeps == Keeps::Unwritten
    }

    /// Waits until there is room for more: the disk has to come after, or, if the answer is not kept, those who read it.
    pub fn poll_room(&self, waker: &Waker) -> Poll<()> {
        let mut state = lock(&self.flight.state);
        state.trim();
        let has_room = match state.tape.keeps {
            Keeps::All => true,
            Keeps::Unwritten => state.tape.len - state.tape.on_disk < UNWRITTEN,
            Keeps::Window => state.tape.held() < WINDOW,
        };
        if has_room {
            return Poll::Ready(());
        }
        state.fetch = Some(waker.clone());
        Poll::Pending
    }

    /// Goes on without those who have not read half of what is held for them.
    pub fn outrun(&self) {
        self.flight.change(|state| {
            let from = state.tape.len - state.tape.held() / 2;
            state.tape.trim(from);
        });
    }
}

/// The next bytes for a reader.
#[derive(Debug)]
pub enum Got {
    /// So many are in the room that was given.
    Bytes(usize),
    /// They are in this file: from there on, so many at least. (Tell of them with [`Seat::has_read`].)
    File(Arc<File>, u64, u64),
    End,
    /// Nothing more comes, and that was not all.
    Cut,
}

/// A place among those who wait for an answer, and read it as it comes.
#[derive(Debug)]
pub struct Seat {
    flight: Arc<Flight>,
    n: usize,
    at: u64,
    /// The chunk that is being read, with where it begins.
    hand: Option<(u64, Arc<Vec<u8>>)>,
}

impl Seat {
    /// Waits for the head of the answer, or for what else becomes of the fetch.
    pub fn poll_head(&self, waker: &Waker) -> Poll<Heard> {
        let mut state = lock(&self.flight.state);
        match &state.stage {
            Some(heard) => Poll::Ready(heard.clone()),
            None => {
                self.waits(&mut state, waker);
                Poll::Pending
            }
        }
    }

    fn waits(&self, state: &mut State, waker: &Waker) {
        if let Some(Some(place)) = state.places.get_mut(self.n) {
            place.waker = Some(waker.clone());
        }
    }

    /// How much of the body has come.
    pub fn has_come(&self) -> u64 {
        lock(&self.flight.state).tape.len
    }

    /// Goes on reading from there.
    pub fn go_to(&mut self, at: u64) {
        (self.at, self.hand) = (at, None);
        self.moved();
    }

    /// Tells whoever fetches it where this reader is.
    fn moved(&self) {
        let waker = {
            let mut state = lock(&self.flight.state);
            if let Some(Some(place)) = state.places.get_mut(self.n) {
                place.at = self.at;
            }
            if state.tape.keeps == Keeps::Window { state.fetch.take() } else { None }
        };
        waker.into_iter().for_each(Waker::wake);
    }

    /// Reads on, into `room`.
    pub fn poll_read(&mut self, waker: &Waker, room: &mut [u8]) -> Poll<Got> {
        loop {
            if let Some((begins, chunk)) = &self.hand
                && let Some(rest) = usize::try_from(self.at - begins).ok().and_then(|from| chunk.get(from..)).filter(|rest| !rest.is_empty())
            {
                let n = rest.len().min(room.len());
                room[..n].copy_from_slice(&rest[..n]);
                self.at += n as u64;
                return Poll::Ready(Got::Bytes(n));
            }
            if self.hand.take().is_some() {
                self.moved();
            }
            let mut state = lock(&self.flight.state);
            if let Some(found) = state.tape.chunk(self.at) {
                drop(state);
                self.hand = Some(found);
                continue;
            }
            let tape = &state.tape;
            if self.at < tape.in_file()
                && let Some((file, body)) = &tape.file
            {
                return Poll::Ready(Got::File(file.clone(), body + self.at, tape.on_disk - self.at));
            }
            return match tape.over {
                _ if self.at < tape.len => Poll::Ready(Got::Cut),
                Some(true) => Poll::Ready(Got::End),
                Some(false) => Poll::Ready(Got::Cut),
                None => {
                    self.waits(&mut state, waker);
                    Poll::Pending
                }
            };
        }
    }

    /// So many bytes were read from the file.
    pub fn has_read(&mut self, n: usize) {
        self.at += n as u64;
        self.moved();
    }

    /// The whole body, if all of it is in memory, and nothing more comes.
    pub(crate) fn body(&self) -> Option<Vec<u8>> {
        let is_over = lock(&self.flight.state).tape.over == Some(true);
        if is_over { self.flight.body() } else { None }
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let waker = {
            let mut state = lock(&self.flight.state);
            state.places[self.n] = None;
            state.free.push(self.n);
            state.fetch.take()
        };
        waker.into_iter().for_each(Waker::wake);
    }
}
