//! The notes that the system puts beside a message (`msg_control`, see cmsg(3)). They are read with their
//! borders looked at: one for which there was no room is cut off, and BSD systems still give its whole length.

use std::{iter, mem, ptr};

/// Room for notes, aligned as the system wants it.
#[derive(Clone, Copy)]
#[repr(align(8))]
pub(crate) struct Notes<const N: usize>(pub(crate) [u8; N]);

const _: () = assert!(mem::align_of::<libc::cmsghdr>() <= mem::align_of::<Notes<0>>());

impl<const N: usize> Notes<N> {
    pub(crate) const EMPTY: Notes<N> = Notes([0; N]);

    /// The notes that a message has brought. `head`: what the system has left of it; its notes are here.
    #[allow(clippy::unnecessary_cast)] // (The type of the length differs from system to system.)
    pub(crate) fn of(&self, head: &libc::msghdr) -> impl Iterator<Item = Note<'_>> {
        read(&self.0[..(head.msg_controllen as usize).min(N)])
    }
}

pub(crate) struct Note<'a> {
    /// The level and the type.
    pub(crate) kind: (libc::c_int, libc::c_int),
    /// As much of it as there was room for.
    pub(crate) data: &'a [u8],
}

impl Note<'_> {
    /// The `N` bytes at `at`, if they have come.
    pub(crate) fn part<const N: usize>(&self, at: usize) -> Option<[u8; N]> {
        self.data.get(at..)?.first_chunk().copied()
    }
}

/// Where the data of a note begin.
// SAFETY: it only computes a length.
const BEFORE: usize = unsafe { libc::CMSG_LEN(0) } as usize;

fn read(mut bytes: &[u8]) -> impl Iterator<Item = Note<'_>> {
    iter::from_fn(move || {
        let head: &[u8; mem::size_of::<libc::cmsghdr>()] = bytes.first_chunk()?;
        // SAFETY: these are as many bytes as the structure has, and it consists of numbers, for which every
        // content is valid. It is copied, so it need not be aligned.
        let head: libc::cmsghdr = unsafe { ptr::read_unaligned(head.as_ptr().cast()) };
        let rest = bytes.get(BEFORE..)?;
        let len = (head.cmsg_len as usize).checked_sub(BEFORE)?.min(rest.len());
        // SAFETY: it only computes a length; `len` is not more than there are bytes.
        let filled_up = unsafe { libc::CMSG_SPACE(len as libc::c_uint) } as usize - BEFORE;
        bytes = rest.get(filled_up..).unwrap_or_default();
        Some(Note { kind: (head.cmsg_level, head.cmsg_type), data: &rest[..len] })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Notes as the system writes them, one after another; `len` is what each says of itself.
    fn written(all: &[(libc::c_int, &[u8])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (kind, data) in all {
            let at = bytes.len();
            // SAFETY: both only compute lengths.
            let (len, space) = unsafe { (libc::CMSG_LEN(data.len() as _), libc::CMSG_SPACE(data.len() as _)) };
            bytes.resize(at + space as usize, 0);
            set(&mut bytes[at..], len as usize, *kind);
            bytes[at + BEFORE..][..data.len()].copy_from_slice(data);
        }
        bytes
    }

    fn set(note: &mut [u8], len: usize, kind: libc::c_int) {
        assert!(note.len() >= mem::size_of::<libc::cmsghdr>());
        // SAFETY: zero is valid for a structure of numbers.
        let mut head: libc::cmsghdr = unsafe { mem::zeroed() };
        (head.cmsg_len, head.cmsg_level, head.cmsg_type) = (len as _, 7, kind);
        // SAFETY: there is room for the structure, and it need not be aligned.
        unsafe { ptr::write_unaligned(note.as_mut_ptr().cast(), head) };
    }

    fn all(bytes: &[u8]) -> Vec<(libc::c_int, &[u8])> {
        read(bytes).map(|note| (note.kind.1, note.data)).collect()
    }

    #[test]
    fn notes_come_back_as_they_were_written() {
        for wanted in [&[][..], &[(1, &b""[..])], &[(1, b"x"), (2, b"12345678"), (3, b""), (4, b"123456789")]] {
            assert_eq!(all(&written(wanted)), wanted);
        }
    }

    #[test]
    fn what_is_cut_off_is_not_made_up() {
        let whole = written(&[(1, b"abcde"), (2, b"12345678")]);
        for len in 0..whole.len() {
            let notes = all(&whole[..len]);
            assert_eq!(notes.len(), usize::from(len >= BEFORE) + usize::from(len >= whole.len() - 8), "{len}");
            for ((_, data), wanted) in notes.iter().zip([&b"abcde"[..], b"12345678"]) {
                assert!(wanted.starts_with(data), "{len}");
            }
        }
        let note = Note { kind: (0, 0), data: b"12345" };
        assert_eq!((note.part(1), note.part::<4>(2), note.part::<1>(6)), (Some(*b"2345"), None, None));
    }

    #[test]
    fn a_length_that_cannot_be_ends_it() {
        for len in [0, 1, BEFORE - 1, BEFORE + 6, 1 << 20, u32::MAX as usize, usize::MAX] {
            let mut bytes = written(&[(1, b"abcde"), (2, b"1234")]);
            set(&mut bytes, len, 1);
            let notes = all(&bytes);
            // Nothing is read twice, and nothing that is not there.
            assert!(notes.iter().map(|(_, data)| data.len()).sum::<usize>() <= bytes.len(), "{len}");
            assert_eq!(notes.is_empty(), len < BEFORE, "{len}");
        }
    }

    #[test]
    fn what_the_system_has_not_written_is_not_read() {
        let mut notes = Notes::<64>::EMPTY;
        let bytes = written(&[(1, b"abcd")]);
        notes.0[..bytes.len()].copy_from_slice(&bytes);
        // SAFETY: zero is valid for this structure of numbers and pointers.
        let mut head: libc::msghdr = unsafe { mem::zeroed() };
        assert_eq!(notes.of(&head).count(), 0);
        head.msg_controllen = bytes.len() as _;
        assert_eq!(notes.of(&head).count(), 1);
        head.msg_controllen = 1000;
        assert!(notes.of(&head).count() >= 1);
    }
}
