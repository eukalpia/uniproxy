//! A text that the master process keeps for its workers: what it knows and they show. It is a file
//! without a name, which every worker gets when it is started (see [`crate::inherit::spawn_with`]).
//! A worker reads it when it is asked, so the text costs nothing until then, and the master never
//! waits for a worker.

use std::fs::File;
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::fs::FileExt;

/// Before the text: its length and its [`sum`], 8 bytes each.
const HEAD: usize = 16;
/// The longest text.
pub const MOST: usize = 1 << 20;

/// The side of the master.
#[derive(Debug)]
pub struct Board(File);

impl Board {
    pub fn new() -> io::Result<Board> {
        nameless().map(Board)
    }

    /// The number by which a worker finds it, see [`Reader::inherited`].
    pub fn number(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    /// Reads it in this process, as a worker does in its own.
    pub fn reader(&self) -> io::Result<Reader> {
        self.0.try_clone().map(Reader)
    }

    /// The text from now on; cut off after [`MOST`] bytes.
    pub fn write(&self, text: &str) -> io::Result<()> {
        let text = &text.as_bytes()[..text.floor_char_boundary(MOST)];
        let all = [&(text.len() as u64).to_le_bytes()[..], &sum(text).to_le_bytes(), text].concat();
        self.0.write_all_at(&all, 0)
    }
}

/// The side of a worker.
#[derive(Debug)]
pub struct Reader(File);

impl Reader {
    /// The one with this number, if the master has given it and nobody has taken it yet.
    pub fn inherited(number: &str) -> Option<Reader> {
        crate::inherit::claim(number.parse().ok()?, is_file).map(|fd| Reader(fd.into()))
    }

    /// The text as it is now. `None`: there is none yet.
    pub fn read(&self) -> Option<String> {
        // The master may be writing at this moment: then the sum does not fit, and it is read again.
        (0..100).find_map(|_| self.once())
    }

    fn once(&self) -> Option<String> {
        let mut head = [0; HEAD];
        self.0.read_exact_at(&mut head, 0).ok()?;
        let (len, wanted) = (u64::from_le_bytes(*head.first_chunk()?), u64::from_le_bytes(*head.last_chunk()?));
        let mut text = vec![0; usize::try_from(len).ok().filter(|len| *len <= MOST)?];
        self.0.read_exact_at(&mut text, HEAD as u64).ok()?;
        String::from_utf8(text).ok().filter(|text| sum(text.as_bytes()) == wanted)
    }
}

/// FNV-1a. (The one of the standard library may be another one in the next version of this program, and
/// the master may be of the version before.)
fn sum(text: &[u8]) -> u64 {
    text.iter().fold(0xcbf2_9ce4_8422_2325, |sum, b| (sum ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3))
}

fn is_file(fd: BorrowedFd<'_>) -> bool {
    // SAFETY: a structure of numbers, for which zero is valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open, and `st` is writable.
    unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) == 0 && st.st_mode & libc::S_IFMT == libc::S_IFREG }
}

#[cfg(target_os = "linux")]
fn nameless() -> io::Result<File> {
    // SAFETY: a string with a zero at its end, and no flags but one.
    let fd = crate::sys::cvt(unsafe { libc::memfd_create(c"uniproxy".as_ptr(), libc::MFD_CLOEXEC) })?;
    // SAFETY: `fd` was just created and is owned by nobody else.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// A file that has a name for a moment: one that nobody can have made before, and that only its owner may read.
#[cfg(not(target_os = "linux"))]
fn nameless() -> io::Result<File> {
    nameless_in(&std::env::temp_dir())
}

#[cfg(not(target_os = "linux"))]
fn nameless_in(dir: &std::path::Path) -> io::Result<File> {
    use std::hash::{BuildHasher, RandomState};
    use std::os::unix::fs::OpenOptionsExt;
    let mut tries = 0u32;
    loop {
        // (Every `RandomState` has keys of its own.)
        let path = dir.join(format!("uniproxy-board-{:016x}", RandomState::new().hash_one(tries)));
        match File::options().read(true).write(true).create_new(true).mode(0o600).open(&path) {
            Ok(file) => return std::fs::remove_file(&path).map(|()| file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 8 => tries += 1,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_is_the_last_one_that_was_written() {
        let board = Board::new().unwrap();
        let reader = board.reader().unwrap();
        assert_eq!(reader.read(), None);
        for text in ["master since 12\n", "", "a longer text than before\nof two lines\n", "short"] {
            board.write(text).unwrap();
            assert_eq!(reader.read().as_deref(), Some(text));
        }
        board.write(&"ä".repeat(MOST)).unwrap();
        assert_eq!(reader.read().unwrap().len(), MOST);
    }

    #[test]
    fn a_text_is_never_read_in_halves() {
        let board = Board::new().unwrap();
        let reader = board.reader().unwrap();
        board.write("0").unwrap();
        std::thread::scope(|s| {
            s.spawn(|| (0..3000u32).for_each(|n| board.write(&(n % 10).to_string().repeat(1 + n as usize % 5000)).unwrap()));
            for _ in 0..3000 {
                let Some(text) = reader.read() else { continue };
                assert!(!text.is_empty() && text.bytes().all(|b| b == text.as_bytes()[0]), "{text}");
            }
        });
        assert!(reader.read().is_some());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn the_file_is_for_its_owner_alone_and_has_no_name() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("uniproxy-nameless-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = nameless_in(&dir).unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_number_that_is_no_such_file_is_refused() {
        let (_read, pipe) = crate::inherit::ready_pipe().unwrap();
        for bad in ["", "x", "-1", "0", "2", "999999", &pipe.as_raw_fd().to_string()] {
            assert!(Reader::inherited(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_number_has_one_reader() {
        let board = Board::new().unwrap();
        board.write("text").unwrap();
        let fd = std::os::fd::IntoRawFd::into_raw_fd(board.0.try_clone().unwrap());
        crate::inherit::as_if_inherited(fd).unwrap();
        let reader = Reader::inherited(&fd.to_string()).unwrap();
        assert!(Reader::inherited(&fd.to_string()).is_none());
        assert_eq!(reader.read().as_deref(), Some("text"));
    }
}
