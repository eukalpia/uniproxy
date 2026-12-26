//! What an import gives: a configuration that UniProxy has accepted, or errors with their lines.

use crate::diag::{Diagnostic, Diags, Severity};
use crate::refused::{self, Line};
use crate::text::comment;

/// Так начинается сообщение о том, что импортёр сам себя не понял: это ошибка импортёра, а не файла.
pub const OWN_BUG: &str = "сгенерированный конфиг не прошёл проверку UniProxy (внутренняя ошибка)";

/// Результат конвертации.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversion {
    /// YAML, если конвертация прошла без ошибок. Иначе `None`.
    pub yaml: Option<String>,
    /// Предупреждения и ошибки, по возрастанию строки.
    pub diagnostics: Vec<Diagnostic>,
}

impl Conversion {
    /// Код выхода CLI: 0 — чисто, 1 — есть ошибки, 2 — только предупреждения.
    pub fn exit_code(&self) -> i32 {
        if self
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
        {
            1
        } else if !self.diagnostics.is_empty() {
            2
        } else {
            0
        }
    }
}

/// The configuration `body` under a head that names `file_name` and the warnings. It is read as UniProxy
/// reads it: what is not accepted there is an error at the line that said it, and nothing is given out.
/// `lines` are the lines of the source.
pub fn finish(file_name: &str, body: &str, diags: Diags, lines: &[Line<'_>]) -> Conversion {
    let diagnostics = diags.into_sorted();
    let mut yaml = String::new();
    yaml.push_str(&format!(
        "# Сгенерировано uniproxy-import из {}.\n",
        comment(file_name)
    ));
    let warnings: Vec<&Diagnostic> = diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .collect();
    if warnings.is_empty() {
        yaml.push_str("# Предупреждений нет.\n");
    } else {
        yaml.push_str(&format!("# Предупреждения ({}):\n", warnings.len()));
        for w in warnings {
            let loc = if w.line == 0 {
                "весь файл".to_string()
            } else {
                format!("строка {}", w.line)
            };
            yaml.push_str(&format!("#   {loc}: {}\n", comment(&w.message)));
        }
    }
    yaml.push_str(body);
    // Validate the final YAML with its comment header included, so the importer never emits text
    // that uniproxy-config did not accept.
    if let Err(errors) = uniproxy_config::from_yaml(&yaml, "uniproxy.yaml") {
        let mut diags = Diags::new();
        for d in diagnostics {
            match d.severity {
                Severity::Warning => diags.warn(d.line, d.message),
                Severity::Error => diags.error(d.line, d.message),
            }
        }
        match refused::by_lines(&errors, &yaml, lines) {
            Some(told) => told.into_iter().for_each(|(line, message)| diags.error(line, message)),
            None => {
                let text: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
                diags.error(0, format!("{OWN_BUG}: {}", text.join("; ")));
            }
        }
        return failed(diags);
    }
    Conversion {
        yaml: Some(yaml),
        diagnostics,
    }
}

/// No configuration, only what has been said.
pub fn failed(diags: Diags) -> Conversion {
    Conversion { yaml: None, diagnostics: diags.into_sorted() }
}
