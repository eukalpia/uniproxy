#![no_main]

//! A crt-list: every line that is not empty or a comment is either a line or an error, the numbers
//! point at the right lines, and what a line has is in the forms that the list allows.

use libfuzzer_sys::fuzz_target;
use uniproxy_tls::parse_crt_list;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let text = text.as_ref();
    let body: Vec<usize> = text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .map(|(i, _)| i + 1)
        .collect();

    let (lines, errors): (Vec<usize>, Vec<usize>) = match parse_crt_list(text) {
        Ok(parsed) => {
            assert!(parsed.notes.iter().all(|(n, _)| body.contains(n)), "a note on a line that is not a line");
            (parsed.lines.iter().map(|l| l.number).collect(), Vec::new())
        }
        Err(errors) => (Vec::new(), errors.iter().map(|(n, _)| *n).collect()),
    };
    if let Ok(parsed) = parse_crt_list(text) {
        for line in &parsed.lines {
            assert!(line.file.split_whitespace().count() == 1 && !line.file.contains('['), "a file name with a space: {:?}", line.file);
            for f in &line.filters {
                assert!(!f.name.is_empty() && f.name == f.name.to_lowercase(), "a filter that is not lower case: {:?}", f.name);
            }
            if let (Some(min), Some(max)) = (line.tls.min_version, line.tls.max_version) {
                assert!(min <= max, "a minimum above the maximum on line {}", line.number);
            }
            if let Some(alpn) = &line.tls.alpn {
                assert!(alpn.iter().all(|p| p == "h2" || p == "http/1.1"), "an ALPN that is not offered: {alpn:?}");
            }
        }
    }

    // Every bad line is reported, and only the bad ones: each line on its own gives the same verdict as
    // in the file, and a good line that is read is not read twice.
    let mut seen: Vec<usize> = lines.iter().chain(errors.iter()).copied().collect();
    seen.sort_unstable();
    let before = seen.len();
    seen.dedup();
    assert_eq!(seen.len(), before, "a line is read twice");
    assert!(seen.iter().all(|n| body.contains(n)), "a line number that is not a body line");
    for (i, line) in text.lines().enumerate() {
        if !body.contains(&(i + 1)) {
            continue;
        }
        let alone_is_bad = parse_crt_list(line).is_err();
        assert_eq!(alone_is_bad, errors.contains(&(i + 1)), "line {} is judged other in the file than alone: {line:?}", i + 1);
    }
});
