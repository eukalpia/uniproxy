//! CLI: `uniproxy-import haproxy.cfg > uniproxy.yaml`.
//!
//! Предупреждения идут в stderr. YAML — в stdout, только если ошибок нет.
//! Коды выхода: 0 — чисто, 1 — ошибки (или неверное использование), 2 — только предупреждения.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path] = args.as_slice() else {
        eprintln!("использование: uniproxy-import <haproxy.cfg> > uniproxy.yaml");
        return ExitCode::from(1);
    };

    let src = match uniproxy_import::read_config(Path::new(path)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{path}: не читается: {e}");
            return ExitCode::from(1);
        }
    };

    let file = Path::new(path)
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());
    let base = Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));

    let conversion = uniproxy_import::convert(&src, &file, Some(base));
    for d in &conversion.diagnostics {
        eprintln!("{}", d.render(&file));
    }
    if let Some(yaml) = &conversion.yaml {
        print!("{yaml}");
    }
    ExitCode::from(conversion.exit_code() as u8)
}
