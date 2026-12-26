//! Odd words, lines and sections in every place of haproxy.cfg. Whatever is written there, the import
//! ends with an error that names a line, or with a configuration that UniProxy takes, in which the words
//! of haproxy.cfg are values and nothing else.

use std::path::{Path, PathBuf};

use uniproxy_import::{OWN_BUG, convert};

/// One of them is put in the place of each word. `zq` shows where it has got to.
const WORDS: &[&str] = &[
    "\"\"", "zq", "\"zq, zq: 1\"", "\"zq}\\n  zq: {zq: \"", "\"\\r\\n\\r\\nzq\"", "\"zq\\x00\"", "\"zq \\\" zq: [\"", "'zq\\'", "\\#zq", "\"- zq\"", "*zq", "\\&zq", "!zq", "\"|\"", "\"> \"",
    "%zq", "%[zq", "\"%[zq]\"", "%[src]", "{zq}", "\"[zq: \"", "\"zq: zq\"", "null", "~", "yes", "off", "default", "none", "0", "00", "1", "-1", "+1", "7", "4294967295", "4294967296",
    "99999999999999999999", "9223372036854775807", "31536000000", "1.5", "1e9", "0x10", "1k", "1g", "0s", "1us", "1000us", "9000d", "999999999999h", "zq\u{e9}", "\u{a0}zq", "\u{2028}zq", "\u{feff}", "zq:zq", "zq.zq", "zq@zq",
    "zq,zq", "zq,", "/", "/zq", "zq/", "/zq/../zq", "*", "*.zq.example", ":", ":0", ":80", ":65536", "10.0.0.1", "10.0.0.1:80", "10.0.0.0/8", "[::1]:80", "::1", "http://zq", "if", "unless",
    "{", "}", "||", "or", "!", "--", "-i", "-f", "\"'\"", "\"\\\\\"", "\"\\t\"", "from", "src", "GET", "get",
];

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/odd")
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(dir().join(name)).unwrap()
}

/// What is wrong with the import of `src`, if anything is.
fn wrong(src: &str) -> Option<String> {
    let c = convert(src, "haproxy.cfg", Some(&dir()));
    if let Some(bug) = c.diagnostics.iter().find(|d| d.message.starts_with(OWN_BUG)) {
        return Some(bug.message.clone());
    }
    let yaml = c.yaml?;
    let bare = bare_words(&yaml);
    bare.contains("zq").then(|| format!("a word outside of quotes: {}", bare.lines().find(|l| l.contains("zq")).unwrap_or("")))
}

/// The configuration without its comments and without what stands in quotes.
fn bare_words(yaml: &str) -> String {
    let mut out = String::new();
    for line in yaml.lines().filter(|l| !l.starts_with('#')) {
        let (mut quoted, mut escaped) = (false, false);
        for c in line.chars() {
            match c {
                _ if escaped => escaped = false,
                '\\' if quoted => escaped = true,
                '"' => quoted = !quoted,
                c if !quoted => out.push(c),
                _ => {}
            }
        }
        out.push('\n');
    }
    out
}

/// Where the words of a line are.
fn words_of(line: &str) -> Vec<(usize, usize)> {
    let (mut out, mut start, mut quote, mut escaped) = (Vec::new(), None, None, false);
    for (i, c) in line.char_indices() {
        let blank = quote.is_none() && !escaped && (c == ' ' || c == '\t');
        match (blank, start) {
            (true, Some(at)) => {
                out.push((at, i));
                start = None;
            }
            (false, None) => start = Some(i),
            _ => {}
        }
        match c {
            _ if escaped => escaped = false,
            '\\' if quote != Some('\'') => escaped = true,
            '"' | '\'' if quote == Some(c) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(c),
            _ => {}
        }
    }
    out.extend(start.map(|at| (at, line.len())));
    out
}

/// All odd files made of `name`: a word replaced, taken away or added, a line taken away, written twice or with
/// other blanks, a section written twice.
fn odd_files(name: &str) -> Vec<(String, String)> {
    let whole = fixture(name);
    let lines: Vec<&str> = whole.lines().collect();
    let with = |at: usize, new: &str| lines.iter().enumerate().map(|(i, l)| if i == at { new } else { l }).collect::<Vec<_>>().join("\n");
    let mut out = Vec::new();
    let long = "a".repeat(300);
    let odd_words = || WORDS.iter().copied().chain([long.as_str()]);
    for (at, line) in lines.iter().enumerate().filter(|(_, l)| !l.starts_with('#')) {
        let words = words_of(line);
        let mut add = |new: String| out.push((format!("{name}:{}: {new}", at + 1), with(at, &new)));
        for &(from, to) in &words {
            odd_words().for_each(|odd| add(format!("{}{odd}{}", &line[..from], &line[to..])));
            add(format!("{}{}", &line[..from], &line[to..]));
        }
        odd_words().for_each(|odd| add(format!("{line} {odd}")));
        add(String::new());
        add(format!("{line}\n{line}"));
        let texts: Vec<&str> = words.iter().map(|&(a, b)| &line[a..b]).collect();
        add(texts.join("\t"));
        if let ([kind, _, ..], false) = (texts.as_slice(), line.starts_with(' ')) {
            let body: Vec<&str> = lines[at + 1..].iter().copied().take_while(|l| l.starts_with(' ')).collect();
            let twice = format!("{whole}\n{kind} zq\n{}", body.join("\n"));
            out.push((format!("{name}:{}: the section twice", at + 1), twice));
        }
    }
    out
}

/// Numbers that look random and are the same each time.
struct Dice(u64);

impl Dice {
    fn new(seed: u64) -> Dice {
        Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn below(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % sides as u64) as usize
    }
}

/// `name` with some of its lines gone, and some in two places.
fn mixed(name: &str, whole: &str, seed: u64) -> (String, String) {
    let mut dice = Dice::new(seed);
    let gone = 1 + dice.below(20);
    let mut lines: Vec<&str> = whole.lines().filter(|l| !l.starts_with(' ') || dice.below(200) >= gone).collect();
    for _ in 0..dice.below(3) {
        let from = lines[dice.below(lines.len())];
        if from.starts_with(' ') {
            lines.insert(1 + dice.below(lines.len() - 1), from);
        }
    }
    (format!("{name}, mixed {seed}"), lines.join("\n"))
}

/// `name` with letters where they do not belong, and pieces cut out.
fn torn(name: &str, whole: &str, seed: u64) -> (String, String) {
    const LETTERS: &[char] = &['"', '\'', '\\', '$', '{', '}', '[', ']', '(', ')', '%', '#', ':', ',', '\t', ' ', '\r', '\n', '\0', '\u{a0}', '\u{3000}', '\u{feff}', 'é', '😀', '\u{85}'];
    let mut dice = Dice::new(seed);
    let mut letters: Vec<char> = whole.chars().collect();
    for _ in 0..1 + dice.below(4) {
        let at = dice.below(letters.len());
        if dice.below(4) == 0 {
            letters.drain(at..letters.len().min(at + dice.below(60)));
        } else {
            letters.insert(at, LETTERS[dice.below(LETTERS.len())]);
        }
    }
    (format!("{name}, torn {seed}"), letters.into_iter().collect())
}

/// Some of both kinds.
fn broken_files(name: &str, seeds: std::ops::Range<u64>) -> Vec<(String, String)> {
    let whole = fixture(name);
    seeds.flat_map(|seed| [mixed(name, &whole, seed), torn(name, &whole, seed)]).collect()
}

/// Tells of what is wrong with every `step`th of the files.
fn go_through(files: Vec<(String, String)>, step: usize, first: usize) {
    let files: Vec<_> = files.iter().skip(first).step_by(step).collect();
    let found = std::sync::Mutex::new(std::collections::BTreeMap::<String, String>::new());
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                while let Some((what, src)) = files.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) {
                    let why = std::panic::catch_unwind(|| wrong(src)).unwrap_or_else(|_| Some("a panic".into()));
                    if let Some(why) = why {
                        found.lock().unwrap().entry(why).or_insert_with(|| what.clone());
                    }
                }
            });
        }
    });
    let found = found.into_inner().unwrap();
    let list: Vec<String> = found.iter().map(|(why, what)| format!("{what}\n    {why}")).collect();
    assert!(list.is_empty(), "{} of {}:\n{}", list.len(), files.len(), list.join("\n"));
}

#[test]
fn the_files_are_taken_as_they_are() {
    for name in ["http.cfg", "tcp.cfg", "process.cfg"] {
        let c = convert(&fixture(name), name, Some(&dir()));
        let errors: Vec<_> = c.diagnostics.iter().filter(|d| d.severity == uniproxy_import::Severity::Error).collect();
        assert!(errors.is_empty(), "{name}: {errors:#?}");
    }
}

/// Some of all kinds: the rest is for `all_odd_inputs`.
#[test]
fn odd_inputs_are_errors_with_a_line_or_values_in_quotes() {
    for (name, step) in [("http.cfg", 797), ("tcp.cfg", 397), ("process.cfg", 397)] {
        go_through(odd_files(name), step, 0);
        go_through(broken_files(name, 0..25), 1, 0);
    }
}

/// All of them, for whoever adds a keyword: write it into one of the files and run this.
/// `ODD=file.cfg:STEP:FIRST` for a part of them.
#[test]
#[ignore = "takes minutes"]
fn all_odd_inputs() {
    let part = std::env::var("ODD").unwrap_or_default();
    let mut part = part.split(':');
    let name = part.next().unwrap_or("");
    let mut number = |or: usize| part.next().and_then(|n| n.parse().ok()).unwrap_or(or);
    let (step, first) = (number(1), number(0));
    for name in ["http.cfg", "tcp.cfg", "process.cfg"].into_iter().filter(|n| name.is_empty() || *n == name) {
        go_through(odd_files(name), step, first);
        go_through(broken_files(name, 0..10_000), step, first);
    }
}
