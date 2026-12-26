//! Проверки здоровья: `option httpchk`, `http-check`, `tcp-check`.

use crate::lexer::Word;
use uniproxy_config::model::CheckKind;

/// Проверка здоровья: HTTP (`option httpchk`) или TCP (`option tcp-check` / голый `check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Http {
        method: Option<String>,
        uri: Option<String>,
        line: usize,
    },
    Tcp {
        line: usize,
    },
    /// `option mysql-check`, `pgsql-check`, `ldap-check`, `ssl-hello-chk`: a wire check.
    Wire {
        kind: CheckKind,
        line: usize,
    },
}

/// What `option httpchk` says of the request.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Httpchk {
    pub method: Option<String>,
    pub uri: Option<String>,
    /// The version of HTTP, which a check of ours does not take.
    pub version: Option<String>,
    /// The Host header, a log-format.
    pub host: Option<String>,
}

/// The method of a check, which UniProxy takes in capitals only.
pub(super) fn method(text: &str) -> Result<String, String> {
    match !text.is_empty() && text.bytes().all(|b| b.is_ascii_uppercase()) {
        true => Ok(text.to_owned()),
        false => Err(format!("метод {text:?} не переносится: нужны заглавные буквы, например GET или HEAD")),
    }
}

/// `option httpchk [URI | МЕТОД URI [ВЕРСИЯ [ХОСТ]]]`, as HAProxy reads it: one word is the URI.
pub(super) fn httpchk_args(rest: &[Word]) -> Result<Httpchk, String> {
    let word = |i: usize| rest.get(i).map(|w| w.text.clone());
    let (method, uri) = if rest.len() == 1 { (None, word(0)) } else { (word(0), word(1)) };
    if rest.len() > 4 {
        return Err(format!("option httpchk: лишнее слово \"{}\"", rest[4].text));
    }
    let method = method.map(|m| self::method(&m)).transpose().map_err(|why| format!("option httpchk: {why}"))?;
    if uri.as_ref().is_some_and(|u| !u.starts_with('/') && u != "*") {
        return Err("option httpchk: URI должен начинаться с \"/\" (или быть \"*\")".into());
    }
    let version = word(2);
    if version.as_ref().is_some_and(|v| v.contains("\r\n")) {
        return Err("option httpchk: заголовки после версии HAProxy больше не принимает, для них есть http-check send".into());
    }
    Ok(Httpchk { method, uri, version, host: word(3) })
}
