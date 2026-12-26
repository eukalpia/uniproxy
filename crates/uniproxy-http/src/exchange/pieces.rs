//! A part of a large file, made of the pieces that it lies in (`cache.slice`; `slice` of nginx). Those that are in the
//! cache are taken from there, and the others are fetched when it is their turn, or a little before: who looks at the
//! end of a film has the server send the end of it, and who leaves in the middle has fetched no more than that.
//!
//! The first piece says what the answer is. Each one after it has to be of the same version of the file; if the file has
//! changed meanwhile the answer is cut, which the client sees, and all pieces are fetched again.

use std::cell::{Cell, RefCell};
use std::io;
use std::rc::Rc;
use std::sync::Arc;

use uniproxy_buf::Buf;
use uniproxy_cache::disk::Stored;
use uniproxy_cache::{Follows, Piece, PieceLook, Place, Seat, Status, StoreTicket, Whole};
use uniproxy_core::sessions::Session;
use uniproxy_files::Content::Stretch;
use uniproxy_rt::{self as rt, Leaving};

use super::attempt::LEFT;
use super::fetch::{Asker, NoClient, Obtained, Served, Template};
use super::flow::Flow;
use super::stored::{Bytes, Ready, open, send, tell};
use super::watch::{Caller, Watch};
use super::{Exchange, Fail, From, Outlet};
use crate::decide::{Plan, unix_now};
use crate::files::{Content, Reader};
use crate::reply::Pages;
use crate::service::Worker;

/// Where a piece is.
enum Supply {
    Here(Whole),
    /// On its way from the server.
    Comes(Piece, Seat),
}

impl Supply {
    fn piece(&self) -> &Piece {
        match self {
            Supply::Here(whole) => &whole.piece,
            Supply::Comes(piece, _) => piece,
        }
    }
}

/// Looks for the piece `n`. `Err`: it has to be fetched.
async fn look(whole: &StoreTicket, n: u64) -> Result<Whole, Option<Box<StoreTicket>>> {
    let found = match whole.look_for_piece(n, unix_now()) {
        PieceLook::Here(piece) => return Ok(piece),
        PieceLook::Miss(ticket) => return Err(Some(ticket)),
        PieceLook::OnDisk(found) => found,
    };
    match open(&found).await {
        Some(stored) if found.is_fresh(&stored, unix_now()) => found.piece(stored).ok_or(None),
        Some(stored) => Err(found.past(stored).map(Box::new)),
        None => Err(found.missed().map(Box::new)),
    }
}

/// What has come of the request for a piece. `Err`: it is none, and what has become of the client if that is known.
fn supply(obtained: Obtained) -> Result<(Supply, Status), Option<Result<bool, Fail>>> {
    match obtained {
        Obtained::Old(ticket, status) => Ok((Supply::Here(ticket.old_piece(None, unix_now()).ok_or(None)?), status)),
        Obtained::Comes { coming, seat, status, .. } => Ok((Supply::Comes(Piece::of_coming(&coming).ok_or(None)?, seat), status)),
        Obtained::Done(done) => Err(Some(done)),
        Obtained::Alone(_) => Err(None),
    }
}

/// Answers a request for a part of a file that is not in the cache as a whole, from the piece `first` on.
pub(super) async fn serve<O: Outlet>(to: &mut Caller<'_, O>, (whole, first): (Box<StoreTicket>, u64), plan: &mut Plan, from: From<'_>, w: &Rc<Worker>, pages: Pages<'_>, ex: &mut Exchange) -> Served {
    let Some(caches) = w.svc.site_caches[plan.site].as_ref() else { return Served::Alone(whole) };
    let mut asker = Asker { to, plan, from, pages, w, caches, ex, silence: None, began: rt::now() };
    // (The pieces after the first one are asked for while this one is on its way.)
    if !asker.is_known().await {
        return Served::Done(Err(LEFT));
    }
    let (supply, status) = match look(&whole, first).await {
        Ok(piece) => (Supply::Here(piece), Status::Hit),
        Err(None) => return Served::Alone(whole),
        Err(Some(ticket)) => match supply(asker.obtain(ticket).await) {
            Ok(found) => found,
            Err(Some(done)) => return Served::Done(done),
            // The server has no pieces for us: the client asks for its part by itself.
            Err(None) => {
                whole.is_not_in_pieces(unix_now());
                return Served::Alone(whole);
            }
        },
    };
    let template = asker.template();
    let Asker { to, plan, ex, silence, .. } = asker;
    let Follows { head, part } = supply.piece().answer(&whole, unix_now());
    let (at, len) = part.map_or((0, 0), |(at, len)| (at, len.unwrap_or(0)));
    let pieces = Sliced { template, first: supply.piece().clone(), whole, at: Cell::new(at), end: at + len, now: RefCell::new(Some(Now::Waits(first, supply))), ahead: RefCell::new(None) };
    tell(ex, plan, pages, status);
    let ready = Ready { head, body: Bytes::Sliced(Box::new(pieces)), status, client: silence };
    let sending = std::pin::pin!(send(to.out, &ready, plan, from.session, pages, ex));
    Served::Done(to.watch.during(sending).await.unwrap_or(Err(Fail::Gone("CD"))))
}

/// The bytes from `at` to `end` of a file in pieces.
pub(crate) struct Sliced {
    template: Template,
    whole: Box<StoreTicket>,
    /// The piece that the head of the answer was made of.
    first: Piece,
    at: Cell<u64>,
    end: u64,
    now: RefCell<Option<Now>>,
    /// The next one is on its way: this place says that somebody waits for it.
    ahead: RefCell<Option<(u64, Option<Seat>)>>,
}

/// The piece that is being read.
enum Now {
    /// It is known where it is.
    Waits(u64, Supply),
    /// (`_stored` outlives the reader: see [`Bytes`].)
    Here { reader: Reader, _stored: Option<Arc<Stored>> },
    Flow(Flow),
}

fn broken(why: &'static str) -> io::Error {
    io::Error::other(why)
}

impl Sliced {
    pub fn left(&self) -> u64 {
        self.end - self.at.get()
    }

    pub async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
        while self.left() > 0 {
            // (Only one reads at a time. If it gives up, nobody goes on.)
            let taken = self.now.borrow_mut().take();
            let now = match taken {
                Some(now @ (Now::Here { .. } | Now::Flow(_))) => now,
                taken => match self.next(taken).await {
                    Ok(now) => now,
                    Err(e) => return (Err(e), buf),
                },
            };
            let (got, back) = match &now {
                Now::Here { reader, .. } => reader.recv(buf).await,
                Now::Flow(flow) => flow.recv(buf).await,
                Now::Waits(..) => (Ok(0), buf),
            };
            buf = back;
            match got {
                Ok(0) => {}
                Ok(n) => {
                    self.at.set(self.at.get() + n as u64);
                    *self.now.borrow_mut() = Some(now);
                    self.look_ahead();
                    return (Ok(n), buf);
                }
                Err(e) => return (Err(e), buf),
            }
        }
        (Ok(0), buf)
    }

    /// Where the bytes from `at` on come from.
    async fn next(&self, known: Option<Now>) -> io::Result<Now> {
        let (at, size) = (self.at.get(), self.whole.piece_size());
        let n = at / size;
        let supply = match known {
            Some(Now::Waits(number, supply)) if number == n => supply,
            _ => self.fetch(n).await?,
        };
        let piece = supply.piece();
        if !piece.goes_with(&self.first) {
            self.whole.forget_all(unix_now());
            return Err(broken("the file has changed between two pieces"));
        }
        let skip = at.checked_sub(piece.first).filter(|skip| *skip < piece.len).ok_or_else(|| broken("not the piece that was asked for"))?;
        let len = (piece.len - skip).min(self.left());
        Ok(match supply {
            Supply::Comes(_, seat) => Now::Flow(Flow::new(seat, (skip, Some(len)), false)),
            Supply::Here(whole) => {
                let bytes = whole.bytes(skip, len);
                let (content, stored) = match bytes.place {
                    Place::Memory(body) => (Content::Memory(body), None),
                    Place::File(file, stored) => (Content::Disk(file), Some(stored)),
                };
                Now::Here { reader: Reader::new(content, &Stretch { from: bytes.from, len: bytes.len }), _stored: stored }
            }
        })
    }

    async fn fetch(&self, n: u64) -> io::Result<Supply> {
        let ahead = self.ahead.borrow_mut().take();
        let ticket = match look(&self.whole, n).await {
            Ok(piece) => return Ok(Supply::Here(piece)),
            Err(ticket) => ticket.ok_or_else(|| broken("no place for a piece"))?,
        };
        // Nobody but the cache gets what comes: it is asked for by a client that does not exist.
        let Template { w, site, route, peer, .. } = &self.template;
        let plan = self.template.plan_again().zip(w.svc.site_caches[*site].as_ref());
        let (mut plan, caches) = plan.ok_or_else(|| broken("nobody to ask"))?;
        let snapshot = plan.snapshot.clone();
        let pages = Pages { w, site: *site, route: *route, snap: snapshot.as_deref() };
        let (session, mut never, mut no_client, mut ex) = (Session::unlisted(*peer), Leaving::NEVER, NoClient, Exchange::new(0));
        let to = &mut Caller { out: &mut no_client, watch: Watch::new(&mut never, false) };
        let obtained = Box::pin(Asker { to, plan: &mut plan, from: self.template.from(&session), pages, w, caches, ex: &mut ex, silence: None, began: rt::now() }.obtain(ticket)).await;
        drop(ahead);
        supply(obtained).map(|(supply, _)| supply).map_err(|_| broken("the server has not sent a piece"))
    }

    /// Has the next piece fetched when half of this one has gone, so that the client does not have to wait for the server
    /// between two of them.
    fn look_ahead(&self) {
        let (at, size) = (self.at.get(), self.whole.piece_size());
        let next = at / size + 1;
        let is_time = at % size >= size / 2 && next.saturating_mul(size) < self.end;
        if !is_time || self.ahead.borrow().as_ref().is_some_and(|(n, _)| *n == next) {
            return;
        }
        let mut place = None;
        if let PieceLook::Miss(ticket) = self.whole.look_for_piece(next, unix_now())
            && let Some((lead, seat)) = ticket.join(None)
        {
            if let Some(lead) = lead {
                self.template.order(&ticket, lead, None).begin();
            }
            place = Some(seat);
        }
        *self.ahead.borrow_mut() = Some((next, place));
    }
}
