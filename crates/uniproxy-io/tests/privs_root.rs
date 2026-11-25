//! Separate binary: actually drops root, which affects the whole process. Runs only as root
//! (the Linux test container); elsewhere it checks nothing.

use uniproxy_io::privs::{Account, Drop, drop_privileges};

#[test]
fn root_drops_to_nobody_and_cannot_come_back() {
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
    let nobody = Account { uid: 65534, gid: 65534, name: "nobody".into() };
    drop_privileges(&Drop { user: Some(nobody), group: Some(65534), chroot: None }).unwrap();
    assert_eq!(uniproxy_io::effective_uid(), 65534);
    tx.send(()).unwrap();
    assert_eq!(early.join().unwrap(), 65534, "an earlier thread kept root");
}
