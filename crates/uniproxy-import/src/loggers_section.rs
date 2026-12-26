//! Sections `loggers NAME`: named groups of log endpoints (configuration.txt 8.3.5). Each `log`
//! line of the group is a target, and the group is named by `log to NAME` in a section (or
//! `do-log to NAME` in a rule).

use crate::diag::Diags;
use crate::sections::{Kind, Section};

/// The groups of the file, in the order they are written, each with its targets and their lines.
pub fn build(sections: &[Section], diags: &mut Diags) -> Vec<(String, Vec<(String, usize)>)> {
    let mut out: Vec<(String, Vec<(String, usize)>)> = Vec::new();
    for s in sections.iter().filter(|s| s.kind == Kind::Loggers) {
        let Some(name) = s.name.clone() else {
            diags.error(s.line, "секция loggers без имени");
            continue;
        };
        if out.iter().any(|(n, _)| *n == name) {
            diags.error(s.line, format!("loggers \"{name}\" уже объявлен"));
            continue;
        }
        let mut targets = Vec::new();
        for d in &s.body {
            match d.words[0].text.as_str() {
                "log" if d.words.len() > 1 => {
                    let text = d.words[1..].iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ");
                    targets.push((text, d.line));
                }
                "log" => diags.error(d.line, "log: нужна цель"),
                other => diags.error(d.line, format!("директива \"{other}\" не допускается в секции loggers")),
            }
        }
        out.push((name, targets));
    }
    out
}
