//! The access log file is opened by root before it drops its rights: what it opens is the file
//! the operator named.

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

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
