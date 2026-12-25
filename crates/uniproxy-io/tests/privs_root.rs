//! Dropping root, which affects the whole process: each of these needs one of its own, as nextest
//! gives it. They run as root only (`as_root` of the CI, the Linux test container); elsewhere they
//! check nothing.

use uniproxy_io::privs::{Account, Drop, drop_privileges};

fn nobody() -> Drop {
    let nobody = Account { uid: 65534, gid: 65534, name: "nobody".into() };
    Drop { user: Some(nobody), group: Some(65534), ..Drop::default() }
}

#[test]
fn as_root_the_process_drops_to_nobody_and_cannot_come_back() {
    if uniproxy_io::effective_uid() != 0 {
        eprintln!("not root: skipped");
        return;
    }
    // A thread started before the drop must be covered too.
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let early = std::thread::spawn(move || {
        rx.recv().unwrap();
        uniproxy_io::effective_uid()
    });
    drop_privileges(&nobody()).unwrap();
    assert_eq!(uniproxy_io::effective_uid(), 65534);
    tx.send(()).unwrap();
    assert_eq!(early.join().unwrap(), 65534, "an earlier thread kept root");
}

/// The groups of root would open files that are for root's helpers alone.
#[test]
fn as_root_a_group_alone_leaves_none_of_roots_groups() {
    if uniproxy_io::effective_uid() != 0 {
        eprintln!("not root: skipped");
        return;
    }
    // SAFETY: two group ids, which are read.
    assert_eq!(unsafe { libc::setgroups(2, [0, 4].as_ptr()) }, 0);
    drop_privileges(&Drop { user: None, ..nobody() }).unwrap();
    let mut left = [0; 64];
    // SAFETY: room for 64 group ids, as is said.
    let n = unsafe { libc::getgroups(64, left.as_mut_ptr()) };
    assert!(n >= 0 && left[..n as usize].iter().all(|g| *g == 65534), "{:?}", &left[..n as usize]);
}

/// The user's groups are looked up where they stand, which is not below the new root.
#[test]
fn as_root_the_groups_of_the_user_are_found_with_a_chroot() {
    if uniproxy_io::effective_uid() != 0 {
        eprintln!("not root: skipped");
        return;
    }
    let of = |chroot: Option<std::path::PathBuf>| {
        let daemon = Account { uid: 1, gid: 1, name: "daemon".into() };
        drop_privileges(&Drop { user: Some(daemon), chroot, ..Drop::default() })
    };
    let dir = std::env::temp_dir().join(format!("uniproxy-chroot-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    of(Some(dir)).unwrap();
    assert_eq!((uniproxy_io::effective_uid(), std::fs::read_dir("/").unwrap().count()), (1, 0));
}

/// A right that the configuration needs stays, in the threads that start afterwards as well; the
/// others do not.
#[cfg(target_os = "linux")]
#[test]
fn as_root_only_the_rights_that_are_named_outlive_the_change_of_the_user() {
    use uniproxy_io::connect::may_be_foreign;
    use uniproxy_io::privs::Rights;
    let reserved = || std::net::TcpListener::bind("127.0.0.1:923").is_ok();
    if uniproxy_io::effective_uid() != 0 || may_be_foreign().is_err() || !reserved() {
        eprintln!("not root: skipped");
        return;
    }
    let keep = Rights { net_raw: true, ..Rights::default() };
    drop_privileges(&Drop { keep, ..nobody() }).unwrap();
    assert_eq!(uniproxy_io::effective_uid(), 65534);
    let of_thread = std::thread::spawn(move || (may_be_foreign().is_ok(), reserved())).join().unwrap();
    assert_eq!([(may_be_foreign().is_ok(), reserved()), of_thread], [(true, false); 2]);
}
