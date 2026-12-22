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

/// `option httpchk [МЕТОД] [URI] [ВЕРСИЯ] [ХОСТ]`. Возвращает метод, uri и флаг «версия проигнорирована».
pub(super) fn httpchk_args(rest: &[Word]) -> Result<(Option<String>, Option<String>, bool), String> {
    match rest {
        [] => Ok((None, None, false)),
        [one] if one.text.starts_with('/') => Ok((None, Some(one.text.clone()), false)),
        [method] => Ok((Some(method.text.clone()), None, false)),
        [method, uri] if uri.text.starts_with('/') => {
            Ok((Some(method.text.clone()), Some(uri.text.clone()), false))
        }
        [method, uri, version]
            if uri.text.starts_with('/') && version.text.starts_with("HTTP/") =>
        {
            Ok((Some(method.text.clone()), Some(uri.text.clone()), true))
        }
        _ => Err("option httpchk: заголовок Host в проверке не переносится".into()),
    }
}
