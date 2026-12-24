//! Properties of `name` over arbitrary bytes, and over an alphabet of the bytes that make up
//! hard paths. The rules are the ones in the design; these check that no input breaks them.

use proptest::prelude::*;
use uniproxy_files::{Named, Options, name};

const ALPHABET: &[u8] = b"/./%2ef5c\\0a";

/// What must hold for the file a path names.
fn check_file(file: &[u8], options: Options) {
    assert!(!file.starts_with(b"/"), "leading slash in {file:?}");
    assert!(!file.contains(&b'\\'), "backslash in {file:?}");
    assert!(!file.contains(&0), "NUL in {file:?}");
    assert!(file.iter().all(|&b| b >= 0x20 && b != 0x7f), "control byte in {file:?}");
    if file.is_empty() {
        // The root itself.
        return;
    }
    for (i, seg) in file.split(|&b| b == b'/').enumerate() {
        assert!(!seg.is_empty() && seg != b"." && seg != b"..", "bad segment in {file:?}");
        if !options.hidden {
            assert!(
                seg[0] != b'.' || (i == 0 && seg == b".well-known"),
                "hidden segment in {file:?}"
            );
        }
    }
}

/// Whatever `name` says must be consistent with itself.
fn check(path: &[u8], options: Options) {
    match name(path, options) {
        Named::File { file, .. } => check_file(&file, options),
        Named::Elsewhere(p) => {
            assert_eq!(p.first(), Some(&b'/'));
            assert!(!p.starts_with(b"//") && !p.starts_with(b"/\\"), "{p:?}");
            // The redirect target is a fixed point: it is served as it is.
            match name(&p, options) {
                Named::File { file, .. } => check_file(&file, options),
                other => panic!("{p:?} from {path:?} gives {other:?}"),
            }
        }
        Named::NotFound => {}
    }
}

/// `name` as a path, with each byte escaped or not as `how` says.
fn spelled(name: &[u8], how: &[u8]) -> Vec<u8> {
    let mut path = vec![b'/'];
    for (i, &b) in name.iter().enumerate() {
        match how.get(i).copied().unwrap_or(0) % 3 {
            _ if b == b'/' => path.push(b),
            0 if b != b'%' => path.push(b),
            1 => path.extend(format!("%{b:02x}").bytes()),
            _ => path.extend(format!("%{b:02X}").bytes()),
        }
    }
    path
}

proptest! {
    /// One name has one path that serves it: rules on the path cannot be passed by spelling it in
    /// another way.
    #[test]
    fn every_spelling_of_a_name_leads_to_one_path(
        chars in proptest::collection::vec(any::<u8>(), 1..24),
        hows in proptest::collection::vec(any::<u8>(), 24),
    ) {
        let hidden = Options { hidden: true };
        let canonical = |path: &[u8]| match name(path, hidden) {
            Named::File { .. } => Some(path.to_vec()),
            Named::Elsewhere(p) => Some(p),
            Named::NotFound => None,
        };
        let one = canonical(&spelled(&chars, &[2; 24]));
        assert_eq!(canonical(&spelled(&chars, &hows)), one, "{chars:?}");
        assert_eq!(canonical(&spelled(&chars, &[])), one, "{chars:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    #[test]
    fn arbitrary_bytes_never_break_the_rules(path in proptest::collection::vec(any::<u8>(), 0..64)) {
        check(&path, Options::default());
        check(&path, Options { hidden: true });
    }

    #[test]
    fn hard_alphabet_never_breaks_the_rules(
        slash in any::<bool>(),
        chars in proptest::collection::vec(proptest::sample::select(ALPHABET.to_vec()), 0..48),
    ) {
        let mut path = Vec::with_capacity(chars.len() + 1);
        if slash {
            path.push(b'/');
        }
        path.extend_from_slice(&chars);
        check(&path, Options::default());
        check(&path, Options { hidden: true });
    }
}
