//! The access log file is opened by root before it drops its rights: what it opens is the file
//! the operator named.

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use uniproxy_log::{LogOptions, Logger, Sink};

/// An empty directory of this test, under the target's temporary directory.
fn dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("file-open-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn try_open(path: &Path) -> std::io::Result<Logger> {
    Logger::try_start(Sink::File(path.to_path_buf()), LogOptions::default())
}

#[test]
fn a_new_file_is_created_0640() {
    let path = dir("mode").join("access.log");
    let logger = try_open(&path).expect("opened");
    drop(logger);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o640);
}

#[test]
fn a_symbolic_link_at_the_last_step_is_not_followed() {
    let dir = dir("symlink");
    let target = dir.join("victim");
    fs::write(&target, "untouched\n").unwrap();
    let link = dir.join("access.log");
    symlink(&target, &link).unwrap();

    let err = try_open(&link).err().expect("refused");
    assert!(err.to_string().contains("access.log"), "{err}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "untouched\n");
}

#[test]
fn a_directory_is_refused_with_its_path() {
    let dir = dir("directory");
    let err = try_open(&dir).err().expect("refused");
    assert!(err.to_string().contains(&dir.display().to_string()), "{err}");
}

#[test]
fn a_fifo_nobody_reads_does_not_hold_the_start() {
    let dir = dir("fifo");
    let fifo = dir.join("pipe.log");
    assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());

    let (tx, rx) = mpsc::channel();
    let path = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(try_open(&path).is_err());
    });
    let refused = rx.recv_timeout(Duration::from_secs(10)).expect("the start was held up by the FIFO");
    assert!(refused, "a FIFO with no reader was opened");
}

#[test]
fn the_standard_devices_still_work() {
    for name in ["/dev/null", "/dev/stdout", "/dev/stderr"] {
        if Path::new(name).exists() {
            let logger = try_open(Path::new(name));
            assert!(logger.is_ok(), "{name}: {:?}", logger.err());
        }
    }
}

/// What `logrotate` does without `copytruncate`: the file gets another name, and a new one its name.
#[test]
fn the_log_goes_on_in_a_new_file_when_the_old_one_is_moved() {
    let dir = std::env::temp_dir().join(format!("uniproxy-log-moved-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (path, moved) = (dir.join("access.log"), dir.join("access.log.1"));
    let logger = Logger::try_start(Sink::File(path.clone()), LogOptions::default()).unwrap();
    let handle = logger.handle();
    let until = |file: &std::path::Path, text: &str| {
        let began = std::time::Instant::now();
        while !std::fs::read_to_string(file).is_ok_and(|all| all.contains(text)) {
            assert!(began.elapsed() < std::time::Duration::from_secs(10), "{text}");
            handle.log(|line| line.push_str(text));
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    };
    until(&path, "before");
    std::fs::rename(&path, &moved).unwrap();
    until(&path, "after");
    drop(logger);
    let old = std::fs::read_to_string(&moved).unwrap();
    assert!(old.ends_with('\n'), "no line is divided between the two");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// In a chroot the name would lead to another file.
#[test]
fn a_log_that_does_not_follow_its_name_stays_with_its_file() {
    let d = dir("stays");
    let (path, moved) = (d.join("access.log"), d.join("access.log.1"));
    let logger = Logger::try_start(Sink::File(path.clone()), LogOptions { follow: false, ..LogOptions::default() }).unwrap();
    std::fs::rename(&path, &moved).unwrap();
    let (handle, since) = (logger.handle(), Instant::now());
    // (A log that follows looks once a second.)
    while since.elapsed() < Duration::from_millis(2500) {
        handle.log(|line| line.push_str("line"));
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(logger);
    assert!(!path.exists());
    assert!(std::fs::read_to_string(&moved).unwrap().lines().count() >= 20);
}

/// A worker that takes the place of one that has crashed serves whether or not its log can be written.
#[test]
fn a_patient_log_begins_when_its_directory_is_there() {
    let d = dir("patient");
    let path = d.join("later").join("access.log");
    assert!(try_open(&path).is_err(), "without patience it is an error");
    let logger = Logger::try_start(Sink::PatientFile(path.clone()), LogOptions::default()).unwrap();
    let handle = logger.handle();
    handle.log(|line| line.push_str("early"));
    std::thread::sleep(Duration::from_millis(200));
    std::fs::create_dir(d.join("later")).unwrap();
    let since = Instant::now();
    let text = loop {
        handle.log(|line| line.push_str("here"));
        std::thread::sleep(Duration::from_millis(100));
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.ends_with("here\n") {
            break text;
        }
        assert!(since.elapsed() < Duration::from_secs(15), "{text}");
    };
    assert!(text.contains("could not be written for") && !text.contains("early"), "{text}");
}

/// `logrotate` has moved the file away, and a process that has given its rights up may not make a new one.
#[test]
fn without_the_right_to_make_a_new_file_the_log_goes_on_in_the_old_one() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("no-right");
    let (path, moved) = (d.join("access.log"), d.join("access.log.1"));
    let allow = |mode| fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
    let logger = try_open(&path).unwrap();
    let handle = logger.handle();
    fs::rename(&path, &moved).unwrap();
    allow(0o555);
    let may = fs::File::create(d.join("may-i")).is_ok();
    let until = |file: &Path, text: &str| {
        let since = Instant::now();
        while !fs::read_to_string(file).is_ok_and(|all| all.contains(text)) {
            assert!(since.elapsed() < Duration::from_secs(10), "{text}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    if !may {
        // (It looks for another file once in a second.)
        std::thread::sleep(Duration::from_millis(1100));
        handle.log(|line| line.push_str("still here"));
        until(&moved, "still here\n");
        std::thread::sleep(Duration::from_millis(1100));
    }
    allow(0o755);
    handle.log(|line| line.push_str("now there"));
    until(&path, "now there\n");
}
