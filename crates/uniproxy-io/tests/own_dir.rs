//! The directory that belongs to the process alone.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::PathBuf;

use uniproxy_io::file::{Disk, Kind, OwnDir, Stat};

struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Temp {
        // (`/var` of macOS is a link.)
        let dir = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("uniproxy-own-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Temp(dir)
    }

    fn own(&self) -> OwnDir {
        let path = self.0.join("cache");
        OwnDir::make(&path, None).unwrap();
        OwnDir::open(&path).unwrap()
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn names(dir: &OwnDir, of: &str) -> Vec<String> {
    let mut all = Vec::new();
    dir.each(of, &mut |name, _| {
        all.push(String::from_utf8(name.to_vec()).unwrap());
        true
    })
    .unwrap();
    all.sort();
    all
}

#[test]
fn it_is_made_for_its_owner_alone_and_a_second_time_only_looked_at() {
    let t = Temp::new("made");
    let path = t.0.join("a/b/cache/");
    OwnDir::make(&path, None).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o700);
    OwnDir::make(&path, None).unwrap();
    // Others may read what is there, if the operator has said so.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    OwnDir::make(&path, None).unwrap();
    OwnDir::open(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o755);
}

#[test]
fn a_link_a_file_and_a_directory_that_others_write_to_are_refused() {
    let t = Temp::new("refused");
    fs::create_dir(t.0.join("real")).unwrap();
    symlink("real", t.0.join("link")).unwrap();
    fs::write(t.0.join("file"), "x").unwrap();
    for mode in [0o770, 0o707, 0o777, 0o1777] {
        let open = t.0.join(format!("open-{mode:o}"));
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(mode)).unwrap();
    }
    for name in ["link", "link/", "file", "open-770", "open-707", "open-777", "open-1777"] {
        let path = t.0.join(name);
        for e in [OwnDir::make(&path, None).unwrap_err(), OwnDir::open(&path).map(drop).unwrap_err()] {
            assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{name}: {e}");
        }
    }
    assert_eq!(OwnDir::open(&t.0.join("none")).map(drop).unwrap_err().kind(), ErrorKind::NotFound);
    let other = Some((uniproxy_io::effective_uid() + 1, 0));
    let e = OwnDir::make(&t.0.join("real"), other).unwrap_err();
    assert!(e.to_string().contains("belongs to the user"), "{e}");
}

#[test]
fn files_come_and_go_below_it() {
    let t = Temp::new("files");
    let dir = t.own();
    let mut file = dir.create("ab/cd/x.tmp").unwrap();
    file.write_all(&[7; 10_000]).unwrap();
    assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(t.0.join("cache/ab")).unwrap().mode() & 0o777, 0o700);
    assert_eq!(dir.create("ab/cd/x.tmp").unwrap_err().kind(), ErrorKind::AlreadyExists);
    dir.rename("ab/cd/x.tmp", "ab/cd/x").unwrap();
    assert_eq!(dir.read("ab/cd/x.tmp", Disk::Wait).unwrap_err().kind(), ErrorKind::NotFound);
    assert_eq!(names(&dir, "ab/cd"), ["x"]);
    assert_eq!((names(&dir, ""), names(&dir, "ab")), (vec!["ab".to_owned()], vec!["cd".to_owned()]));
    let (open, named) = (Stat::of(&file).unwrap(), dir.stat("ab/cd/x").unwrap());
    assert_eq!((open.kind, open.len, open.inode), (Kind::File, 10_000, named.inode));
    file.sync_all().unwrap();
    assert!(dir.stat("ab/cd/x").unwrap().takes >= 10_000, "it is told what the file takes, not how long it is");

    // Who has it open reads it to its end, whatever becomes of the name.
    let read = dir.read("ab/cd/x", Disk::Wait).unwrap();
    assert!(!read.is_removed());
    dir.remove("ab/cd/x").unwrap();
    assert!(read.is_removed());
    assert_eq!(dir.remove("ab/cd/x").unwrap_err().kind(), ErrorKind::NotFound);
    let mut room = [0; 16];
    assert_eq!((read.read_at(&mut room, 9_990, Disk::Wait).unwrap(), room[0]), (10, 7));
    assert!(dir.free().unwrap() > 0);

    dir.create("ab/other").unwrap();
    assert!(dir.remove_dir("ab").is_err(), "it is not empty");
    // What is there can be changed, and nothing else is opened for that.
    let before = dir.read("ab/other", Disk::Wait).unwrap();
    let stays = dir.read("ab/other", Disk::Wait).unwrap().that_stays();
    dir.change("ab/other").unwrap().write_all(b"more").unwrap();
    assert_eq!((before.has_same_bytes(), stays.has_same_bytes()), (false, true));
    symlink("other", t.0.join("cache/ab/link")).unwrap();
    for name in ["ab/none", "ab/link", "ab/cd"] {
        assert!(dir.change(name).is_err(), "{name}");
    }
    dir.remove("ab/link").unwrap();
    dir.rename("ab", "moved").unwrap();
    dir.remove("moved/other").unwrap();
    dir.remove_dir("moved/cd").unwrap();
    dir.remove_dir("moved").unwrap();
    assert!(names(&dir, "").is_empty());
}

#[test]
fn no_name_and_no_link_leads_out() {
    let t = Temp::new("out");
    let dir = t.own();
    fs::write(t.0.join("secret"), "secret").unwrap();
    for name in ["../secret", "/etc/passwd", "a//b", "", ".", "a/..", "a\0b"] {
        assert!(dir.create(name).is_err() && dir.read(name, Disk::Wait).is_err() && dir.remove(name).is_err() && dir.stat(name).is_err(), "{name:?}");
    }
    symlink("../secret", t.0.join("cache/link")).unwrap();
    assert!(dir.read("link", Disk::Wait).is_err());
    assert_eq!(dir.create("link").unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(dir.stat("link").unwrap().kind, Kind::Other);
    let mut kinds = Vec::new();
    dir.each("", &mut |_, st| {
        kinds.push(st.kind);
        true
    })
    .unwrap();
    assert_eq!(kinds, [Kind::Other]);
}

#[test]
fn it_stays_the_same_one_when_its_name_is_given_away() {
    let t = Temp::new("renamed");
    let dir = t.own();
    fs::rename(t.0.join("cache"), t.0.join("moved")).unwrap();
    fs::create_dir(t.0.join("cache")).unwrap();
    dir.create("x").unwrap().write_all(b"here").unwrap();
    let mut text = String::new();
    fs::File::open(t.0.join("moved/x")).unwrap().read_to_string(&mut text).unwrap();
    assert_eq!(text, "here");
}

#[test]
fn going_through_ends_when_it_is_enough() {
    let t = Temp::new("enough");
    let dir = t.own();
    (0..20).for_each(|i| drop(dir.create(&i.to_string()).unwrap()));
    let mut seen = 0;
    dir.each("", &mut |_, _| {
        seen += 1;
        seen < 5
    })
    .unwrap();
    assert_eq!(seen, 5);
}
