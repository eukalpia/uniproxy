//! The body of an answer that is being fetched for many, on its way to one of them: at the pace of this client, from the
//! memory or from the file, whichever has the next bytes.

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::sync::Arc;

use uniproxy_buf::Buf;
use uniproxy_cache::{Got, Seat};
use uniproxy_h1::BodyKind;
use uniproxy_rt::aside;
use uniproxy_rt::file::{Disk, File};

/// The size of a chunk.
const PIECE: usize = 16 * 1024;

pub(crate) struct Flow {
    seat: RefCell<Seat>,
    /// How much of the answer is still to come. `None`: nobody knows.
    left: Cell<Option<u64>>,
    /// Without a length the client needs chunks around the bytes, if it knows them.
    in_chunks: bool,
    /// The rest of a chunk, for which there was no room.
    rest: RefCell<Vec<u8>>,
    over: Cell<bool>,
}

impl Flow {
    /// The part `len` from `from` on, of a body that `seat` reads.
    pub fn new(mut seat: Seat, (from, len): (u64, Option<u64>), in_chunks: bool) -> Flow {
        if from > 0 {
            seat.go_to(from);
        }
        Flow { seat: RefCell::new(seat), left: Cell::new(len), in_chunks: in_chunks && len.is_none(), rest: RefCell::default(), over: Cell::new(false) }
    }

    /// How the bytes are framed.
    pub fn kind(&self) -> BodyKind {
        match self.left.get() {
            Some(len) => BodyKind::Length(len),
            None if self.in_chunks => BodyKind::Chunked,
            None => BodyKind::UntilClose,
        }
    }

    pub fn into_seat(self) -> Seat {
        self.seat.into_inner()
    }

    pub async fn recv(&self, mut buf: Buf) -> (io::Result<usize>, Buf) {
        if !self.rest.borrow().is_empty() {
            let mut rest = self.rest.borrow_mut();
            let n = buf.append(&rest);
            rest.drain(..n);
            return (Ok(n), buf);
        }
        if self.over.get() || self.left.get() == Some(0) {
            return (Ok(0), buf);
        }
        if !self.in_chunks {
            let room = buf.spare_mut();
            let most = self.left.get().map_or(room.len(), |left| room.len().min(usize::try_from(left).unwrap_or(usize::MAX)));
            let read = self.read(&mut room[..most]).await;
            if let Ok(n) = read {
                buf.commit(n);
            }
            return (read, buf);
        }
        let mut piece = vec![0; PIECE];
        let mut framed = match self.read(&mut piece).await {
            Ok(0) => b"0\r\n\r\n".to_vec(),
            Ok(n) => [format!("{n:x}\r\n").as_bytes(), &piece[..n], b"\r\n"].concat(),
            Err(e) => return (Err(e), buf),
        };
        let n = buf.append(&framed);
        framed.drain(..n);
        *self.rest.borrow_mut() = framed;
        (Ok(n), buf)
    }

    /// The next bytes; 0 at the end of the body.
    async fn read(&self, room: &mut [u8]) -> io::Result<usize> {
        let got = poll_fn(|cx| self.seat.borrow_mut().poll_read(cx.waker(), room)).await;
        let n = match got {
            Got::Bytes(n) => n,
            Got::File(file, at, len) => {
                let most = room.len().min(usize::try_from(len).unwrap_or(usize::MAX));
                let n = from_file(&file, at, &mut room[..most]).await?;
                self.seat.borrow_mut().has_read(n);
                n
            }
            Got::End if self.left.get().is_none() => {
                self.over.set(true);
                return Ok(0);
            }
            Got::End | Got::Cut => return Err(io::ErrorKind::UnexpectedEof.into()),
        };
        self.left.set(self.left.get().map(|left| left.saturating_sub(n as u64)));
        Ok(n)
    }
}

async fn from_file(file: &Arc<File>, at: u64, room: &mut [u8]) -> io::Result<usize> {
    let n = match file.read_at(room, at, Disk::Never) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            let (file, most) = (file.clone(), room.len());
            let read = pin!(aside(move || {
                let mut bytes = vec![0; most];
                file.read_at(&mut bytes, at, Disk::Wait).map(|n| {
                    bytes.truncate(n);
                    bytes
                })
            }));
            let bytes = read.await.unwrap_or_else(|| Err(io::Error::other("no thread to read the disk")))?;
            room[..bytes.len()].copy_from_slice(&bytes);
            bytes.len()
        }
        read => read?,
    };
    // A file that ends before the length that was told is broken, not over.
    if n == 0 { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(n) }
}
