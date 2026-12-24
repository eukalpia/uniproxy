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
