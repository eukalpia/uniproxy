#![no_main]

//! Which file a request path names. Checked against itself: a file is named only in its canonical
//! spelling, an other spelling is answered with the canonical one, and the spelling of a file is
//! the same whichever way the path was written.

use libfuzzer_sys::fuzz_target;
use uniproxy_files::{Named, Options, name};

/// The canonical spelling of a segment: a `pchar` as it is, any other byte as `%XX`.
fn spell(segment: &[u8], out: &mut Vec<u8>) {
    for &b in segment {
        if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
}

/// Every byte but '/' as `%XX`: another spelling of the same path.
fn spell_all(rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rest.len() * 3);
    for &b in rest {
        if b == b'/' {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

fn check_file(path: &[u8], file: &[u8], dir: bool, options: Options) {
    // No empty, ".", ".." or hidden part, no NUL, no slash or control byte inside a part.
    for (i, seg) in file.split(|&b| b == b'/').enumerate() {
        if file.is_empty() {
            break;
        }
        assert!(!seg.is_empty() && seg != b"." && seg != b"..", "a file name with an empty or dot part: {path:?}");
        assert!(options.hidden || seg[0] != b'.' || (i == 0 && seg == b".well-known"), "a hidden part is served: {path:?}");
        assert!(seg.iter().all(|&b| b >= 0x20 && b != 0x7f && b != b'\\'), "a control byte in a name: {path:?}");
    }
    assert_eq!(spelled_of(file, dir), path, "a file is served in another spelling than its canonical one");
}

/// The canonical path of a file and its directory flag.
fn spelled_of(file: &[u8], dir: bool) -> Vec<u8> {
    if file.is_empty() {
        return b"/".to_vec();
    }
    let mut spelled = vec![b'/'];
    for (i, seg) in file.split(|&b| b == b'/').enumerate() {
        if i > 0 {
            spelled.push(b'/');
        }
        spell(seg, &mut spelled);
    }
    if dir {
        spelled.push(b'/');
    }
    spelled
}

fuzz_target!(|data: &[u8]| {
    let (flag, path) = match data.split_first() {
        Some((f, rest)) => (*f, rest),
        None => (0, &b""[..]),
    };
    let options = Options { hidden: flag & 1 != 0 };

    match name(path, options) {
        Named::File { file, dir } => check_file(path, &file, dir, options),
        Named::Elsewhere(canon) => {
            // It begins with exactly one '/', and is a fixed point: it names the same file, and it is
            // served there.
            assert!(canon.first() == Some(&b'/') && canon.get(1) != Some(&b'/'), "not one leading slash: {path:?}");
            match name(&canon, options) {
                Named::File { file, dir } => check_file(&canon, &file, dir, options),
                other => panic!("the canonical spelling {canon:?} of {path:?} is {other:?}"),
            }
        }
        Named::NotFound => {}
    }

    // Differential: the same path with every byte but '/' escaped takes the full walk, and must
    // lead to the same canonical path (or to nothing).
    if path.first() == Some(&b'/') && path.len() > 1 && !path.contains(&b'%') {
        let mut escaped = vec![b'/'];
        escaped.extend(spell_all(&path[1..]));
        let canonical = |n: Named<'_>| match n {
            Named::File { file, dir } => Some(spelled_of(&file, dir)),
            Named::Elsewhere(c) => Some(c),
            Named::NotFound => None,
        };
        let a = canonical(name(path, options));
        let b = canonical(name(&escaped, options));
        assert_eq!(a, b, "{path:?} and its escaped spelling {escaped:?} lead to other paths");
    }
});
