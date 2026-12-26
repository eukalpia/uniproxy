//! Страницы ошибок: `errorfile`, `errorloc` и секции `http_errors`.

use std::path::PathBuf;

/// Статусы, которые HAProxy умеет отдавать сам (`errorfile`, `errorloc`, `errorfiles`), и 415 с 416.
pub const ERROR_CODES: [u16; 24] =
    [200, 400, 401, 403, 404, 405, 407, 408, 410, 411, 413, 414, 415, 416, 421, 422, 425, 429, 431, 500, 501, 502, 503, 504];

/// `http_errors: { <имя>: { <код>: <файл> | { loc: <url>, code: 302|303 } } }`: секция,
/// которую сайт импортирует через `errorfiles: <имя>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpErrors {
    pub name: String,
    pub entries: Vec<ErrorEntry>,
    pub file: String,
    pub line: usize,
}

/// Замена встроенной страницы ошибки HAProxy для одного статуса.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorEntry {
    pub code: u16,
    pub action: ErrorAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorAction {
    /// `errorfile`: файл с полным HTTP-ответом (проверяется при загрузке).
    File(PathBuf),
    /// `errorloc` (302) и `errorloc303`: редирект на `url`.
    Loc { url: String, code: u16 },
    /// `http-error status <code> content-type <type> string <text> [hdr <name> <value>]*`: the page
    /// is `body` with these headers. The headers are fixed text, not log-format.
    Text { content_type: String, body: String, headers: Vec<(String, String)> },
}
