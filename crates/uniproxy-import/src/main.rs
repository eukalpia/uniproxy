//! CLI: `uniproxy-import haproxy.cfg > uniproxy.yaml`, `uniproxy-import Caddyfile > uniproxy.yaml`.
//!
//! Предупреждения идут в stderr. YAML — в stdout, только если ошибок нет.
//! Коды выхода: 0 — чисто, 1 — ошибки (или неверное использование), 2 — только предупреждения.

#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "использование: uniproxy-import <haproxy.cfg | Caddyfile> > uniproxy.yaml\n  --caddy <файл>    читать файл с любым именем как Caddyfile";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (is_caddy, path) = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["--caddy", path] | [path, "--caddy"] => (true, (*path).to_owned()),
        [path] if !path.starts_with("--") => (is_caddyfile(Path::new(path)), (*path).to_owned()),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(1);
        }
    };

    let src = match uniproxy_import::read_config(Path::new(&path)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{path}: не читается: {e}");
            return ExitCode::from(1);
        }
    };

    let file = Path::new(&path)
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());
    let base = Path::new(&path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));

    let conversion = if is_caddy {
        uniproxy_import_caddy::convert(&src, &file, &uniproxy_import_caddy::Here { dir: base.to_owned() })
    } else {
        uniproxy_import::convert(&src, &file, Some(base))
    };
    for d in &conversion.diagnostics {
        eprintln!("{}", d.render(&file));
    }
    if let Some(yaml) = &conversion.yaml {
        print!("{yaml}");
    }
    ExitCode::from(conversion.exit_code() as u8)
}

/// The names by which Caddy itself knows its files.
fn is_caddyfile(path: &Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    name.starts_with("Caddyfile") || name.to_ascii_lowercase().ends_with(".caddyfile")
}
