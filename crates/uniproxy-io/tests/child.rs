//! What the master knows of its children, and what they get from it.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use uniproxy_io::board::Board;
use uniproxy_io::inherit::{has_ended, spawn_with};

#[test]
fn a_child_has_ended_when_it_has_and_its_status_is_still_there() {
    let mut child = Command::new("sleep").arg("60").spawn().unwrap();
    assert!(!has_ended(child.id()));
    child.kill().unwrap();
    let began = Instant::now();
    while !has_ended(child.id()) {
        assert!(began.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(has_ended(child.id()));
    assert!(!child.wait().unwrap().success());
    assert!(has_ended(child.id()), "it is nobody's child any more");
    assert!(has_ended(std::process::id()), "nor is this process its own");
}

#[test]
fn a_child_inherits_the_board() {
    let board = Board::new().unwrap();
    board.write("for the child").unwrap();
    let mut cat = Command::new("sh");
    cat.arg("-c").arg(format!("cat <&{}", board.number())).stdout(Stdio::piped());
    let out = spawn_with(&mut cat, vec![board.number()]).unwrap().wait_with_output().unwrap();
    // Its place in the file is at the beginning, for nothing here has moved it.
    assert!(out.stdout.ends_with(b"for the child"), "{out:?}");
}
