//! Конфиг UniProxy: строгий YAML 1.2 → типизированная модель `model::Config`.
//!
//! Все ошибки собираются разом и несут `файл:строка:колонка`.
//! Формат описан в `docs/config.md`, JSON Schema — в `docs/config.schema.json`.

// Большой литерал JSON Schema в `json!` требует больше глубины рекурсии, чем по умолчанию.
#![recursion_limit = "512"]
#![forbid(unsafe_code)]

pub mod filters;
pub mod health_parse;
pub mod model;
pub mod value;

mod decode;
mod error;
pub mod log_routes;
mod schema_json;
mod snippets;
pub mod stats_guard;
mod syntax;

pub use error::ConfigError;
pub use model::Config;

use error::{Diags, Pos};

/// Разбирает и проверяет конфиг. При любой ошибке возвращает все найденные ошибки,
/// отсортированные по позиции.
pub fn from_yaml(src: &str, file_name: &str) -> Result<Config, Vec<ConfigError>> {
    let mut diags = Diags::new(file_name);
    let root = syntax::parse(src, &mut diags);
    let config = match root {
        Some(root) if !diags.is_full() => decode::decode(&snippets::expand(root, &mut diags), &mut diags),
        _ => None,
    };
    if diags.has_errors() {
        return Err(diags.into_sorted());
    }
    match config {
        Some(c) => Ok(c),
        None => {
            diags.err(
                Pos { line: 1, col: 1 },
                "внутренняя ошибка разбора конфига",
                None,
            );
            Err(diags.into_sorted())
        }
    }
}

/// JSON Schema (draft 2020-12) для редакторов. Совпадает с `docs/config.schema.json`.
pub fn json_schema() -> String {
    schema_json::json_schema()
}
