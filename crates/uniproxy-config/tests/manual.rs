//! The examples of the manual load: somebody copies them.

use uniproxy_config::from_yaml;

/// The `yaml` blocks of docs/config.md, with the line where each begins.
fn blocks() -> Vec<(usize, String)> {
    let manual = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/config.md")).unwrap();
    let mut found = Vec::new();
    let mut open: Option<(usize, String, usize)> = None;
    for (n, line) in manual.lines().enumerate() {
        let bare = line.trim_start();
        match &mut open {
            None if bare.starts_with("```yaml") => open = Some((n + 1, String::new(), line.len() - bare.len())),
            None => {}
            Some(_) if bare == "```" => found.extend(open.take().map(|(at, text, _)| (at, text))),
            Some((_, text, indent)) => {
                text.push_str(line.get(*indent..).unwrap_or(""));
                text.push('\n');
            }
        }
    }
    found
}

fn indented(text: &str, by: usize) -> String {
    text.lines().map(|l| format!("{:by$}{l}\n", "")).collect()
}

/// Many examples are a part of a configuration: the rest of a small one is put around them.
fn ways(text: &str) -> Vec<String> {
    let site = "sites:\n  example.org:\n    to: 10.0.0.1:8080\n";
    let of_site = |more: &str| format!("sites:\n  example.org:\n{more}{}", indented(text, 4));
    vec![
        text.to_owned(),
        format!("{text}{site}"),
        of_site(""),
        of_site("    to: 10.0.0.1:8080\n"),
        of_site("    to: 10.0.0.1:8080\n    health:\n").replace("health:\n    ", "health:\n      "),
    ]
}

/// `env:NAME` with something in its place.
fn without_env(text: &str) -> String {
    let mut parts = text.split("env:");
    let mut out = parts.next().unwrap_or("").to_owned();
    for part in parts {
        out.push_str(&"t".repeat(48));
        out.push_str(part.trim_start_matches(|c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'));
    }
    out
}

#[test]
fn every_example_of_the_manual_loads() {
    let all = blocks();
    assert!(all.len() > 60, "{}", all.len());
    let mut bad = Vec::new();
    for (at, text) in &all {
        // (What the machine of the reader has, and this one does not.)
        let text = &without_env(text).replace("@logs:", "@10.0.0.9:");
        let errors: Vec<_> = ways(text).iter().filter_map(|w| from_yaml(w, "example").err()).collect();
        if errors.len() == ways(text).len() {
            let few = errors.iter().min_by_key(|e| e.len()).unwrap();
            bad.push(format!("docs/config.md:{at}: {}", few.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("; ")));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
