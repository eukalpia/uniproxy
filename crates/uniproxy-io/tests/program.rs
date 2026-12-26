//! Programs that work for the proxy for a moment.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use uniproxy_io::inherit;
use uniproxy_io::program::{End, Program};

fn file(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("uniproxy-program-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

/// `script` in a shell, which gets `file` as `$1`.
fn shell(script: &str, file: &Path) -> Program {
    let args = ["sh", "-c", script, "sh"].map(OsStr::new).into_iter().chain([file.as_os_str()]).collect::<Vec<_>>();
    Program::start(Path::new("/bin/sh"), &args, &[(OsStr::new("PATH"), OsStr::new("/usr/bin:/bin"))], false).unwrap()
}

fn end_of(program: &mut Program) -> End {
    let began = Instant::now();
    loop {
        if let Some(end) = program.ended() {
            return end;
        }
        assert!(began.elapsed() < Duration::from_secs(20), "it runs for ever");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The number that the script has written into `file`.
fn number_in(file: &Path) -> u32 {
    let began = Instant::now();
    loop {
        match std::fs::read_to_string(file).ok().filter(|t| t.ends_with('\n')).and_then(|t| t.trim().parse().ok()) {
            Some(n) => return n,
            None => assert!(began.elapsed() < Duration::from_secs(20)),
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn goes_away(pid: u32) {
    let began = Instant::now();
    while inherit::kill(pid, 0).is_ok() {
        assert!(began.elapsed() < Duration::from_secs(20), "{pid} is still there");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn it_ends_with_a_code_or_by_a_signal() {
    let nothing = file("nothing");
    for (script, end) in [("exit 0", End::Code(0)), ("exit 7", End::Code(7)), ("kill -9 $$", End::Signal(9))] {
        let mut program = shell(script, &nothing);
        assert_eq!(end_of(&mut program), end, "{script}");
        assert_eq!(program.ended(), None, "it is told once");
    }
}

#[test]
fn it_gets_the_arguments_and_the_environment_that_it_is_given_and_no_open_file() {
    let out = file("env");
    let kept = [(); 10].map(|()| std::fs::File::open("/dev/null").unwrap());
    let open = "for n in 0 1 2 3 4 5 6 7 8 9; do if { true <&$n; } 2>/dev/null; then echo open $n; fi; done";
    let script = format!("{{ echo \"$0 $#\"; env; {open}; cat; echo to nobody >&2; }} > \"$1\"");
    let args = ["name", "-c", &script, "zero", out.to_str().unwrap(), "a b;$(c)"];
    let env = [("ONE", "x=y z"), ("PATH", "/usr/bin:/bin")].map(|(n, v)| (OsStr::new(n), OsStr::new(v)));
    let mut program = Program::start(Path::new("/bin/sh"), &args.map(OsStr::new), &env, true).unwrap();
    assert_eq!(end_of(&mut program), End::Code(0));
    let text = std::fs::read_to_string(&out).unwrap();
    std::fs::remove_file(&out).unwrap();
    assert!(text.starts_with("zero 2\n") && text.contains("\nONE=x=y z\n") && !text.contains("HOME="), "{text}");
    let open: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("open ")).collect();
    assert_eq!(open, ["0", "1", "2"], "{text}");
    drop(kept);
}

#[test]
fn what_it_leaves_behind_is_ended_with_it() {
    let pid = file("left");
    let mut program = shell("sleep 600 & echo $! > \"$1\"; exit 0", &pid);
    assert_eq!(end_of(&mut program), End::Code(0));
    goes_away(number_in(&pid));
    std::fs::remove_file(&pid).unwrap();
}

#[test]
fn it_can_be_asked_to_end_and_be_ended_with_its_children() {
    // As in the workers, whose threads have these signals blocked.
    uniproxy_io::signal::block_termination().unwrap();
    let pid = file("asked");
    let mut asked = shell("sleep 600 & echo $! > \"$1\"; wait", &pid);
    let child = number_in(&pid);
    assert_eq!(asked.ended(), None);
    asked.ask_to_end();
    assert_eq!(end_of(&mut asked), End::Signal(libc::SIGTERM));
    goes_away(child);

    let _ = std::fs::remove_file(&pid);
    let mut deaf = shell("trap '' TERM; sleep 600 & echo $! > \"$1\"; wait; wait", &pid);
    let child = number_in(&pid);
    deaf.ask_to_end();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(deaf.ended(), None, "it does not listen");
    deaf.kill();
    assert_eq!(end_of(&mut deaf), End::Signal(libc::SIGKILL));
    goes_away(child);

    let _ = std::fs::remove_file(&pid);
    let dropped = shell("sleep 600 & echo $! > \"$1\"; wait", &pid);
    let child = number_in(&pid);
    drop(dropped);
    goes_away(child);
    std::fs::remove_file(&pid).unwrap();
}

#[test]
fn a_file_that_cannot_be_run_is_an_error_at_once() {
    let text = file("text");
    std::fs::write(&text, "exit 0\n").unwrap();
    for (path, kind) in [(Path::new("/nowhere/at-all"), ErrorKind::NotFound), (&text, ErrorKind::PermissionDenied), (Path::new("/"), ErrorKind::PermissionDenied)] {
        assert_eq!(Program::start(path, &[path.as_os_str()], &[], false).unwrap_err().kind(), kind, "{path:?}");
    }
    let zero = OsStr::new("a\0b");
    assert_eq!(Program::start(Path::new("/bin/sh"), &[zero], &[], false).unwrap_err().kind(), ErrorKind::InvalidInput);
    std::fs::remove_file(&text).unwrap();
}

/// Whatever the file of a program says, it does not become root by it.
#[cfg(target_os = "linux")]
#[test]
fn it_gets_no_more_rights_than_this_process() {
    for (may_rise, kept) in [(true, "0"), (false, "1")] {
        let out = file("rights");
        // (In a thread of its own: what is set there stays.)
        std::thread::scope(|s| {
            s.spawn(|| {
                let args = ["sh", "-c", "grep NoNewPrivs /proc/self/status > \"$1\"", "sh"].map(OsStr::new).into_iter().chain([out.as_os_str()]).collect::<Vec<_>>();
                let mut program = Program::start(Path::new("/bin/sh"), &args, &[(OsStr::new("PATH"), OsStr::new("/usr/bin:/bin"))], may_rise).unwrap();
                assert_eq!(end_of(&mut program), End::Code(0));
            });
        });
        assert_eq!(std::fs::read_to_string(&out).unwrap().split_whitespace().last(), Some(kept));
        std::fs::remove_file(&out).unwrap();
    }
}
