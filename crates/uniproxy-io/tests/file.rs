use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::path::PathBuf;

use uniproxy_io::file::{Dir, Disk, File, Links, Opened, is_absent, is_refused_link, read_whole};

/// A directory of the test's own, removed at its end.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        let dir = std::env::temp_dir().join(format!("uniproxy-file-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Temp(dir)
    }

    fn dir(&self) -> Dir {
        Dir::at(&self.0, Disk::Wait).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn file(dir: &Dir, name: &str) -> File {
    match dir.open(name.as_bytes(), Links::Inside, &|_| true, Disk::Wait).unwrap() {
        Opened::File(f) => f,
        other => panic!("{name}: {other:?}"),
    }
}

#[test]
fn only_regular_files_are_files() {
    let t = Temp::new("kinds");
    fs::create_dir(t.0.join("d")).unwrap();
    fs::write(t.0.join("f"), "abc").unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(t.0.join("s")).unwrap();
    assert!(std::process::Command::new("mkfifo").arg(t.0.join("p")).status().unwrap().success());
    let dir = t.dir();
    let open = |name: &str| dir.open(name.as_bytes(), Links::Inside, &|_| true, Disk::Wait);
    assert!(matches!(open("d"), Ok(Opened::Dir)));
    assert!(matches!(open(""), Ok(Opened::Dir)));
    assert_eq!(file(&dir, "f").facts().len, 3);
    // Nobody writes to the pipe: opening it must not wait for that.
    assert!(matches!(open("p"), Ok(Opened::Other)));
    assert!(open("s").is_err(), "a socket cannot be opened");
    for nothing in ["none", "none/x", "f/x", &"x".repeat(300)] {
        assert!(is_absent(&open(nothing).unwrap_err()), "{nothing}");
    }
}

#[test]
fn only_a_regular_file_of_a_sane_size_is_read_whole() {
    let t = Temp::new("whole");
    fs::write(t.0.join("f"), "abc").unwrap();
    assert!(std::process::Command::new("mkfifo").arg(t.0.join("p")).status().unwrap().success());
    let read = |name: &str, most| read_whole(&t.0.join(name), most);
    assert_eq!(read("f", 3).unwrap(), b"abc");
    assert!(read("f", 2).is_err());
    assert!(read("p", 9).is_err(), "nobody writes to it");
    assert!(read("", 9).is_err() && read("none", 9).is_err());
    assert!(read_whole("/dev/zero".as_ref(), 9).is_err());
}

#[test]
fn a_link_that_leads_out_is_told_apart() {
    let t = Temp::new("links");
    std::os::unix::fs::symlink("/etc/passwd", t.0.join("out")).unwrap();
    let e = t.dir().open(b"out", Links::Inside, &|_| true, Disk::Wait).unwrap_err();
    assert!(is_refused_link(&e) && is_absent(&e), "{e}");
    assert!(matches!(t.dir().open(b"out", Links::Follow, &|_| true, Disk::Wait), Ok(Opened::File(_))));
}

#[test]
fn a_file_is_read_from_any_place() {
    let t = Temp::new("read");
    let text: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(t.0.join("f"), &text).unwrap();
    let f = file(&t.dir(), "f");
    f.fetch(0, u64::MAX).unwrap();
    // It is in memory now; a system that cannot tell says that it is not.
    let known = f.is_in_memory(0, text.len() as u64);
    for disk in [Disk::Wait, Disk::Never] {
        let mut room = vec![0; 65_536];
        match f.read_at(&mut room, 100_000, disk) {
            Ok(n) => assert!(n > 0 && room[..n] == text[100_000..100_000 + n]),
            Err(e) => assert!(disk == Disk::Never && !known && e.kind() == std::io::ErrorKind::WouldBlock, "{e}"),
        }
    }
    assert_eq!(f.read_at(&mut [0; 7], 199_996, Disk::Wait).unwrap(), 4, "no more than there is");
    assert_eq!(f.read_at(&mut [0; 7], 200_000, Disk::Wait).unwrap(), 0, "the end");
}

#[test]
fn is_in_memory_does_not_overflow_at_high_offset() {
    let t = Temp::new("high-offset");
    fs::write(t.0.join("f"), "abc").unwrap();
    let f = file(&t.dir(), "f");
    assert!(!f.is_in_memory(u64::MAX, 2));
    assert!(!f.is_in_memory(u64::MAX - 10, 100));
}

#[test]
fn a_change_is_noticed() {
    let t = Temp::new("change");
    fs::write(t.0.join("f"), "one").unwrap();
    let f = file(&t.dir(), "f");
    assert!(f.is_unchanged().unwrap());
    fs::write(t.0.join("f"), "three").unwrap();
    assert!(!f.is_unchanged().unwrap());
    // Another file under the same name.
    fs::write(t.0.join("g"), "three").unwrap();
    let before = *file(&t.dir(), "f").facts();
    fs::rename(t.0.join("g"), t.0.join("f")).unwrap();
    assert_ne!(before, *file(&t.dir(), "f").facts());
}

#[test]
fn a_file_goes_to_a_socket() {
    let t = Temp::new("send");
    let text: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
    fs::write(t.0.join("f"), &text).unwrap();
    let f = file(&t.dir(), "f");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let from = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    from.set_nonblocking(true).unwrap();
    let (mut to, _) = listener.accept().unwrap();
    let reader = std::thread::spawn(move || {
        let mut all = Vec::new();
        to.read_to_end(&mut all).unwrap();
        all
    });
    let (mut at, end) = (11u64, 2_900_000u64);
    while at < end {
        match f.send_to(from.as_fd(), b"", at, (end - at) as usize) {
            Ok(n) => at += n as u64,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(1)),
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(at, end, "no more than asked");
    assert_eq!(f.send_to(from.as_fd(), b"", 3_000_000, 10).unwrap(), 0, "the end of the file");
    drop(from);
    assert!(reader.join().unwrap() == text[11..2_900_000]);
}

/// Both arrive whole and in their order, however little the socket takes at a time. A head alone does
/// not wait for a file that never comes.
#[test]
fn a_head_goes_in_front_of_a_file() {
    let t = Temp::new("head");
    let text: Vec<u8> = (0..400_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(t.0.join("f"), &text).unwrap();
    let f = file(&t.dir(), "f");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let from = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    from.set_nonblocking(true).unwrap();
    let (mut to, _) = listener.accept().unwrap();
    let head: Vec<u8> = (0..3_000_000u32).map(|i| (i % 249) as u8).collect();
    let (last, all) = (7, [&head[..], &text[5..], b"alone"].concat());
    let len = all.len();
    let reader = std::thread::spawn(move || {
        let mut got = vec![0; len];
        to.read_exact(&mut got).unwrap();
        (got, to)
    });
    let send = |head: &[u8], at: u64, most: usize| loop {
        match f.send_to(from.as_fd(), head, at, most) {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(1)),
            sent => break sent.unwrap(),
        }
    };
    let (mut rest, mut at) = (&head[..], 5u64);
    while !rest.is_empty() || at < text.len() as u64 {
        let n = send(rest, at, text.len() - at as usize);
        let of_head = n.min(rest.len());
        rest = &rest[of_head..];
        at += (n - of_head) as u64;
    }
    assert_eq!(send(b"alone", 0, 0), 5);
    let (got, mut to) = reader.join().unwrap();
    assert!(got == all);
    // What was sent before the file turned out to be over is told.
    assert_eq!((send(b"the end", 400_000, 10), send(b"", 400_000, 10)), (last, 0));
    let mut end = [0; 7];
    to.read_exact(&mut end).unwrap();
    assert_eq!(&end, b"the end");
}

#[test]
fn a_directory_is_listed() {
    let t = Temp::new("list");
    fs::create_dir(t.0.join("sub")).unwrap();
    fs::write(t.0.join("sub/a.txt"), "abcd").unwrap();
    fs::create_dir(t.0.join("sub/d")).unwrap();
    for (to, name) in [("a.txt", "link"), ("none", "sub-dangling"), ("../../x", "out"), ("d", "to-d"), (".env", "to-hidden")] {
        std::os::unix::fs::symlink(to, t.0.join("sub").join(name)).unwrap();
    }
    fs::write(t.0.join("sub/.env"), "secret").unwrap();
    let may = |real: &[u8]| real != b"sub/.env";
    let names = |links| {
        let listed = t.dir().list(b"sub", links, &may, 100).unwrap();
        assert!(!listed.more);
        let mut all: Vec<_> = listed.entries.into_iter().map(|e| (String::from_utf8(e.name).unwrap(), e.dir, if e.dir { 0 } else { e.len })).collect();
        all.sort();
        all
    };
    let own = |name: &str, dir, len| (name.to_owned(), dir, len);
    let plain = [own(".env", false, 6), own("a.txt", false, 4), own("d", true, 0)];
    assert_eq!(names(Links::Refuse), plain);
    let inside = [&plain[..], &[own("link", false, 4), own("to-d", true, 0)]].concat();
    assert_eq!(names(Links::Inside), inside, "nothing that cannot be had is told of");
    assert_eq!(names(Links::Follow), [&inside[..], &[own("to-hidden", false, 6)]].concat());
    let two = t.dir().list(b"sub", Links::Inside, &may, 2).unwrap();
    assert!(two.more && two.entries.len() == 2);
    assert!(t.dir().list(b"sub/a.txt", Links::Inside, &may, 2).is_err());
}
